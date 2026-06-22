//! The proof package a claimer publishes, and the commitment the contract
//! stores for it.
//!
//! A contract cannot read its own past event logs, so when a challenger comes
//! to defeat a claim it re-submits the *entire* package as calldata. The first
//! thing the contract does is check that `keccak256(packageBytes)` equals the
//! commitment recorded at claim time; only then does it run the specific fraud
//! test. This module defines the one canonical byte layout that both the Rust
//! reference and the Solidity contract agree on, so the commitment matches.
//!
//! Layout (all lengths are big-endian `u32`, the natural choice for EVM):
//! ```text
//!   u32  num_headers
//!   [80] * num_headers       contiguous block headers, headers[0] builds on the anchor
//!   u32  payment_block_index  index into headers of the block containing the payment
//!   u32  tx_len
//!   [tx_len]                  the payment transaction, legacy (txid-preimage) bytes
//!   u32  merkle_tx_index      position of the payment tx within its block
//!   u32  total_transactions   transaction count of the payment block (fixes shape)
//!   u32  num_siblings
//!   [32] * num_siblings       Merkle proof siblings, leaf level upward
//! ```

use crate::hash::{keccak256, Hash256};
use crate::header::{BlockHeader, HeaderError};
use crate::merkle::MerkleProof;
use crate::reader::{ReadError, Reader};
use crate::tx::{Transaction, TxError};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProofPackage {
    pub headers: Vec<BlockHeader>,
    pub payment_block_index: u32,
    /// Exact wire bytes of the payment transaction (the `txid` is derived from
    /// these, so we keep them verbatim rather than re-serializing).
    pub tx_bytes: Vec<u8>,
    pub merkle: MerkleProof,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PackageError {
    #[error("package decode error: {0}")]
    Read(#[from] ReadError),
    #[error("invalid header in package: {0}")]
    Header(#[from] HeaderError),
    #[error("package contains no headers")]
    NoHeaders,
    #[error("invalid payment transaction in package: {0}")]
    Tx(#[from] TxError),
}

impl ProofPackage {
    /// Encode to the canonical byte layout the contract also understands.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&(self.headers.len() as u32).to_be_bytes());
        for h in &self.headers {
            out.extend_from_slice(&h.serialize());
        }
        out.extend_from_slice(&self.payment_block_index.to_be_bytes());
        out.extend_from_slice(&(self.tx_bytes.len() as u32).to_be_bytes());
        out.extend_from_slice(&self.tx_bytes);
        out.extend_from_slice(&self.merkle.tx_index.to_be_bytes());
        out.extend_from_slice(&self.merkle.total_transactions.to_be_bytes());
        out.extend_from_slice(&(self.merkle.siblings.len() as u32).to_be_bytes());
        for s in &self.merkle.siblings {
            out.extend_from_slice(&s.0);
        }
        out
    }

    /// Decode from the canonical layout, validating structure as it goes.
    pub fn decode(bytes: &[u8]) -> Result<ProofPackage, PackageError> {
        let mut r = Reader::new(bytes);
        let num_headers = read_u32_be(&mut r)?;
        if num_headers == 0 {
            return Err(PackageError::NoHeaders);
        }
        // Never pre-allocate based on an untrusted length: cap the reserved
        // capacity to what the remaining bytes could actually hold (each header
        // is 80 bytes). A lying prefix then fails on `take`, not on a giant
        // allocation.
        let mut headers =
            Vec::with_capacity((num_headers as usize).min(r.remaining() / BlockHeader::SIZE));
        for _ in 0..num_headers {
            let raw = r.take(BlockHeader::SIZE)?;
            headers.push(BlockHeader::parse(raw)?);
        }
        let payment_block_index = read_u32_be(&mut r)?;
        let tx_len = read_u32_be(&mut r)? as usize;
        let tx_bytes = r.take(tx_len)?.to_vec();
        let merkle_tx_index = read_u32_be(&mut r)?;
        let total_transactions = read_u32_be(&mut r)?;
        let num_siblings = read_u32_be(&mut r)?;
        let mut siblings = Vec::with_capacity((num_siblings as usize).min(r.remaining() / 32));
        for _ in 0..num_siblings {
            siblings.push(Hash256(r.take_array()?));
        }
        r.expect_eof()?;

        Ok(ProofPackage {
            headers,
            payment_block_index,
            tx_bytes,
            merkle: MerkleProof {
                tx_index: merkle_tx_index,
                total_transactions,
                siblings,
            },
        })
    }

    /// The on-chain commitment: `keccak256` of the canonical encoding. This is
    /// the value a claim registers and a challenge must reproduce.
    pub fn commitment(&self) -> [u8; 32] {
        keccak256(&self.encode())
    }

    /// The payment txid as the Merkle tree commits it: `sha256d(tx_bytes)`.
    ///
    /// This is byte-for-byte what the contract computes (`dsha256(txBytes)`),
    /// which is *only* correct when `tx_bytes` is the legacy (witness-stripped)
    /// serialization — the txid pre-image. Canonicity is enforced separately in
    /// [`crate::fraud::verify_claim`]; this function never strips a witness, so
    /// the two implementations cannot diverge on the Merkle leaf.
    pub fn payment_txid(&self) -> Hash256 {
        crate::hash::sha256d(&self.tx_bytes)
    }

    /// Parse the payment transaction from its stored bytes (for output scanning
    /// and the canonicity check — not for deriving the txid).
    pub fn payment_tx(&self) -> Result<Transaction, TxError> {
        Transaction::parse(&self.tx_bytes)
    }
}

fn read_u32_be(r: &mut Reader) -> Result<u32, ReadError> {
    Ok(u32::from_be_bytes(r.take_array()?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::builder::{coinbase, mine_block, payment_tx};
    use crate::params::Params;

    fn sample_package() -> ProofPackage {
        let p = Params::regtest();
        let script = vec![0x00, 0x14, 1, 2, 3, 4];
        let cb = coinbase(1, 50_0000_0000, vec![0x6a]);
        let pay = payment_tx(cb.txid(), 0, script, 100_000);
        let block = mine_block(&p, Hash256::ZERO, &[cb, pay.clone()], 1_700_000_000);
        let merkle = MerkleProof::generate(&block.txids, 1).unwrap();
        ProofPackage {
            headers: vec![block.header],
            payment_block_index: 0,
            tx_bytes: pay.serialize_legacy(),
            merkle,
        }
    }

    #[test]
    fn encode_decode_roundtrip() {
        let pkg = sample_package();
        let bytes = pkg.encode();
        let decoded = ProofPackage::decode(&bytes).unwrap();
        assert_eq!(pkg, decoded);
    }

    #[test]
    fn commitment_is_deterministic_and_sensitive() {
        let pkg = sample_package();
        let c1 = pkg.commitment();
        assert_eq!(
            c1,
            ProofPackage::decode(&pkg.encode()).unwrap().commitment()
        );

        // Flipping one byte of the payment changes the commitment.
        let mut tampered = pkg.clone();
        tampered.tx_bytes[10] ^= 0x01;
        assert_ne!(c1, tampered.commitment());
    }

    #[test]
    fn decode_rejects_trailing_bytes() {
        let mut bytes = sample_package().encode();
        bytes.push(0xff);
        assert!(ProofPackage::decode(&bytes).is_err());
    }
}
