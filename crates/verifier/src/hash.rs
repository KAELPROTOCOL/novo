//! 256-bit hashes and Bitcoin's double-SHA256.
//!
//! Bitcoin stores hashes in *internal* (little-endian) byte order on the wire,
//! but block explorers and humans display them *reversed* (big-endian). We keep
//! the internal order in memory and only reverse for `Display`/`from_hex`, which
//! is exactly the convention every other Bitcoin tool uses.

use core::fmt;
use sha2::{Digest, Sha256};

/// A 32-byte hash in Bitcoin internal (little-endian) byte order.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Hash256(pub [u8; 32]);

impl Hash256 {
    pub const ZERO: Hash256 = Hash256([0u8; 32]);

    /// Raw bytes in internal (little-endian) order, as they appear on the wire.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Parse from the big-endian hex string shown by explorers (e.g. a block id).
    pub fn from_hex(s: &str) -> Result<Hash256, HashParseError> {
        let s = s.strip_prefix("0x").unwrap_or(s);
        if s.len() != 64 {
            return Err(HashParseError::BadLength(s.len()));
        }
        let mut be = [0u8; 32];
        for i in 0..32 {
            be[i] = u8::from_str_radix(&s[2 * i..2 * i + 2], 16)
                .map_err(|_| HashParseError::BadHexDigit)?;
        }
        // Explorer order is big-endian; reverse into internal order.
        be.reverse();
        Ok(Hash256(be))
    }

    /// The big-endian hex string an explorer would show.
    pub fn to_hex(&self) -> String {
        let mut be = self.0;
        be.reverse();
        be.iter().map(|b| format!("{b:02x}")).collect()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum HashParseError {
    #[error("hash hex must be 64 chars, got {0}")]
    BadLength(usize),
    #[error("invalid hex digit")]
    BadHexDigit,
}

impl fmt::Display for Hash256 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl fmt::Debug for Hash256 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Hash256({})", self.to_hex())
    }
}

/// Single SHA-256.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize().into()
}

/// Bitcoin's double-SHA256 (`SHA256(SHA256(x))`), used for block ids, txids,
/// and every Merkle node.
pub fn sha256d(data: &[u8]) -> Hash256 {
    Hash256(sha256(&sha256(data)))
}

/// Ethereum's keccak-256 (not NIST SHA3-256). Used for the on-chain commitment
/// to a proof package, so the Rust side can predict exactly what the EVM
/// contract stores and checks.
pub fn keccak256(data: &[u8]) -> [u8; 32] {
    use sha3::{Digest, Keccak256};
    let mut h = Keccak256::new();
    h.update(data);
    h.finalize().into()
}

/// Double-SHA256 of two concatenated 32-byte hashes — one internal Merkle node.
pub fn merkle_parent(left: &Hash256, right: &Hash256) -> Hash256 {
    let mut buf = [0u8; 64];
    buf[..32].copy_from_slice(&left.0);
    buf[32..].copy_from_slice(&right.0);
    sha256d(&buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_double_sha256_known_vector() {
        // sha256d("") — a fixed, independently checkable vector.
        let h = sha256d(b"");
        assert_eq!(
            hex::encode(h.0),
            "5df6e0e2761359d30a8275058e299fcc0381534545f55cf43e41983f5d4c9456"
        );
    }

    #[test]
    fn hex_roundtrip_reverses_byte_order() {
        // Bitcoin genesis block hash, as shown by explorers (big-endian).
        let id = "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f";
        let h = Hash256::from_hex(id).unwrap();
        // Internal order is reversed: leading explorer zeros become trailing bytes.
        assert_eq!(h.0[31], 0x00);
        assert_eq!(h.0[0], 0x6f);
        assert_eq!(h.to_hex(), id);
    }

    #[test]
    fn rejects_bad_length() {
        assert!(matches!(
            Hash256::from_hex("abcd"),
            Err(HashParseError::BadLength(4))
        ));
    }
}
