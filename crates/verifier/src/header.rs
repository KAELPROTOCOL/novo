//! The 80-byte Bitcoin block header and its self-contained checks.

use crate::hash::{sha256d, Hash256};
use crate::reader::{ReadError, Reader};
use crate::u256::{CompactError, U256};

/// A parsed block header. Field order and widths follow the wire format exactly.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockHeader {
    pub version: i32,
    pub prev_blockhash: Hash256,
    pub merkle_root: Hash256,
    pub time: u32,
    pub bits: u32,
    pub nonce: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum HeaderError {
    #[error("header parse error: {0}")]
    Read(#[from] ReadError),
    #[error("a block header is exactly 80 bytes, got {0}")]
    BadLength(usize),
    #[error("invalid compact target: {0}")]
    Compact(#[from] CompactError),
    #[error("proof-of-work below target (hash does not meet difficulty)")]
    InsufficientPow,
    #[error("target is zero")]
    ZeroTarget,
}

impl BlockHeader {
    pub const SIZE: usize = 80;

    /// Parse exactly 80 bytes. Trailing bytes are an error — a header is a fixed
    /// structure and a caller passing extra bytes has a bug we want to surface.
    pub fn parse(bytes: &[u8]) -> Result<BlockHeader, HeaderError> {
        if bytes.len() != Self::SIZE {
            return Err(HeaderError::BadLength(bytes.len()));
        }
        let mut r = Reader::new(bytes);
        let header = BlockHeader {
            version: r.i32_le()?,
            prev_blockhash: Hash256(r.take_array()?),
            merkle_root: Hash256(r.take_array()?),
            time: r.u32_le()?,
            bits: r.u32_le()?,
            nonce: r.u32_le()?,
        };
        r.expect_eof()?;
        Ok(header)
    }

    /// Serialize back to the canonical 80-byte wire form.
    pub fn serialize(&self) -> [u8; 80] {
        let mut out = [0u8; 80];
        out[0..4].copy_from_slice(&self.version.to_le_bytes());
        out[4..36].copy_from_slice(&self.prev_blockhash.0);
        out[36..68].copy_from_slice(&self.merkle_root.0);
        out[68..72].copy_from_slice(&self.time.to_le_bytes());
        out[72..76].copy_from_slice(&self.bits.to_le_bytes());
        out[76..80].copy_from_slice(&self.nonce.to_le_bytes());
        out
    }

    /// The block id: `sha256d` of the 80-byte header, in internal byte order.
    pub fn block_hash(&self) -> Hash256 {
        sha256d(&self.serialize())
    }

    /// The numeric target this header commits to via its `bits` field.
    pub fn target(&self) -> Result<U256, HeaderError> {
        Ok(U256::from_compact(self.bits)?)
    }

    /// The block hash interpreted as a 256-bit number (big-endian), for
    /// comparison against the target. The hash is stored little-endian, so the
    /// numeric value is its reverse.
    fn hash_as_number(&self) -> U256 {
        let mut be = self.block_hash().0;
        be.reverse();
        U256::from_be_bytes(&be)
    }

    /// Check the header's own proof-of-work: `hash <= target` and target valid.
    /// This does *not* check the target is correct for the chain position —
    /// that is the chain's job (see [`crate::chain`]).
    pub fn check_pow(&self) -> Result<U256, HeaderError> {
        let target = self.target()?;
        if target.is_zero() {
            return Err(HeaderError::ZeroTarget);
        }
        if self.hash_as_number() > target {
            return Err(HeaderError::InsufficientPow);
        }
        Ok(target)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Bitcoin mainnet genesis header (80 bytes), a universally known vector.
    fn genesis_bytes() -> Vec<u8> {
        hex::decode(
            "0100000000000000000000000000000000000000000000000000000000000000\
             000000003ba3edfd7a7b12b27ac72c3e67768f617fc81bc3888a51323a9fb8aa\
             4b1e5e4a29ab5f49ffff001d1dac2b7c",
        )
        .unwrap()
    }

    #[test]
    fn parses_genesis_and_recovers_known_block_hash() {
        let h = BlockHeader::parse(&genesis_bytes()).unwrap();
        assert_eq!(h.version, 1);
        assert_eq!(h.bits, 0x1d00_ffff);
        assert_eq!(h.nonce, 2083236893);
        assert_eq!(
            h.block_hash().to_hex(),
            "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f"
        );
    }

    #[test]
    fn genesis_meets_its_own_pow() {
        let h = BlockHeader::parse(&genesis_bytes()).unwrap();
        assert!(h.check_pow().is_ok());
    }

    #[test]
    fn serialize_roundtrips() {
        let h = BlockHeader::parse(&genesis_bytes()).unwrap();
        assert_eq!(&h.serialize()[..], &genesis_bytes()[..]);
    }

    #[test]
    fn mutated_nonce_breaks_pow() {
        let mut h = BlockHeader::parse(&genesis_bytes()).unwrap();
        h.nonce = h.nonce.wrapping_add(1);
        assert_eq!(h.check_pow(), Err(HeaderError::InsufficientPow));
    }

    #[test]
    fn rejects_wrong_length() {
        assert!(matches!(
            BlockHeader::parse(&[0u8; 79]),
            Err(HeaderError::BadLength(79))
        ));
    }
}
