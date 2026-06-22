//! Merkle inclusion proofs against the root committed in a block header.
//!
//! Bitcoin's tree hashes pairs of `txid`s with `sha256d`; when a level has an
//! odd number of nodes the last is duplicated. A proof is the list of sibling
//! hashes from the leaf up to the root, plus the leaf's index and the block's
//! total transaction count.
//!
//! `total_transactions` is load-bearing for security, not convenience: without
//! it a prover can forge a tree of the wrong shape (the CVE-2012-2459 class) or
//! abuse the 64-byte-leaf ambiguity. With it we can (a) require the proof have
//! exactly the depth the transaction count implies, and (b) enforce that the
//! odd-node duplication is the canonical "hash with itself", not an attacker-
//! chosen sibling.

use crate::hash::{merkle_parent, Hash256};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MerkleProof {
    /// Position of the proven transaction within the block (0-based).
    pub tx_index: u32,
    /// Total number of transactions in the block (fixes the tree's shape).
    pub total_transactions: u32,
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
    IndexOutOfRange { index: u32, tx_count: u32 },
    #[error("Merkle proof has the wrong shape for {tx_count} transactions (expected depth {expected}, got {got})")]
    BadShape {
        tx_count: u32,
        expected: usize,
        got: usize,
    },
    #[error(
        "forged odd-node duplication: the last node of an odd level must be hashed with itself"
    )]
    ForgedDuplicate,
}

/// Tree depth implied by a transaction count: the number of `ceil`-halvings
/// needed to reduce it to a single root.
fn depth_for(mut n: u32) -> usize {
    let mut d = 0;
    while n > 1 {
        n = n.div_ceil(2);
        d += 1;
    }
    d
}

impl MerkleProof {
    /// Recompute the Merkle root implied by this proof and a given leaf `txid`,
    /// rejecting any proof whose shape or odd-node duplication is invalid.
    pub fn compute_root(&self, txid: Hash256) -> Result<Hash256, MerkleError> {
        if self.tx_index >= self.total_transactions {
            return Err(MerkleError::IndexOutOfRange {
                index: self.tx_index,
                tx_count: self.total_transactions,
            });
        }
        let expected = depth_for(self.total_transactions);
        if self.siblings.len() != expected {
            return Err(MerkleError::BadShape {
                tx_count: self.total_transactions,
                expected,
                got: self.siblings.len(),
            });
        }

        let mut node = txid;
        let mut index = self.tx_index as u64;
        let mut width = self.total_transactions as u64;
        for sibling in &self.siblings {
            // The last node of an odd-width level is duplicated: the only
            // legitimate sibling is the node itself.
            let last_of_odd_level = index == width - 1 && width % 2 == 1;
            if last_of_odd_level && *sibling != node {
                return Err(MerkleError::ForgedDuplicate);
            }
            node = if index & 1 == 0 {
                merkle_parent(&node, sibling)
            } else {
                merkle_parent(sibling, &node)
            };
            index >>= 1;
            width = width.div_ceil(2);
        }
        Ok(node)
    }

    /// Verify that `txid` is committed under `expected_root` at `tx_index`.
    pub fn verify(&self, txid: Hash256, expected_root: Hash256) -> Result<(), MerkleError> {
        let computed = self.compute_root(txid)?;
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
                tx_count: txids.len() as u32,
            });
        }
        let mut siblings = Vec::new();
        let mut level: Vec<Hash256> = txids.to_vec();
        let mut idx = index as usize;
        while level.len() > 1 {
            let sib = if idx & 1 == 0 {
                // Left child: the next node, or a duplicate of ourselves when
                // we are the odd last node (canonical Bitcoin duplication).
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
            total_transactions: txids.len() as u32,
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
    fn depth_matches_known_counts() {
        assert_eq!(depth_for(1), 0);
        assert_eq!(depth_for(2), 1);
        assert_eq!(depth_for(3), 2);
        assert_eq!(depth_for(4), 2);
        assert_eq!(depth_for(5), 3);
        assert_eq!(depth_for(7), 3);
        assert_eq!(depth_for(8), 3);
        assert_eq!(depth_for(9), 4);
    }

    #[test]
    fn single_leaf_root_is_the_leaf() {
        let l = leaves(1);
        assert_eq!(merkle_root(&l).unwrap(), l[0]);
        let p = MerkleProof::generate(&l, 0).unwrap();
        assert!(p.siblings.is_empty());
        assert_eq!(p.total_transactions, 1);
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

    #[test]
    fn wrong_depth_is_bad_shape() {
        // 8 txs implies depth 3; a proof claiming 2 siblings is malformed.
        let l = leaves(8);
        let mut proof = MerkleProof::generate(&l, 0).unwrap();
        proof.siblings.pop();
        assert!(matches!(
            proof.verify(l[0], merkle_root(&l).unwrap()),
            Err(MerkleError::BadShape { .. })
        ));
    }

    #[test]
    fn forged_odd_duplicate_is_rejected() {
        // 3 leaves: index 2 is the odd last node at level 0; its level-0 sibling
        // must equal itself. Substituting any other hash is a forged duplicate.
        let l = leaves(3);
        let root = merkle_root(&l).unwrap();
        let mut proof = MerkleProof::generate(&l, 2).unwrap();
        assert_eq!(proof.siblings[0], l[2]); // canonical: duplicate of itself
        proof.siblings[0] = sha256d(&[0xff]); // forge it
        assert!(matches!(
            proof.verify(l[2], root),
            Err(MerkleError::ForgedDuplicate)
        ));
    }
}
