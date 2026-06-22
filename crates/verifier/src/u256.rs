//! Minimal unsigned 256-bit integer — only the operations Bitcoin difficulty
//! math needs: compact("bits") <-> target conversion, comparison against a block
//! hash, and the retarget formula `target * actual / expected`.
//!
//! Kept dependency-free and limb-based on purpose: this is the arithmetic that
//! must one day be expressible inside a ZK circuit, so we avoid bignum crates.

use core::cmp::Ordering;
use core::fmt;

/// 256-bit unsigned integer, little-endian limbs (`limbs[0]` is least significant).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct U256 {
    limbs: [u64; 4],
}

impl fmt::Debug for U256 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "U256(0x")?;
        for b in self.to_be_bytes() {
            write!(f, "{b:02x}")?;
        }
        write!(f, ")")
    }
}

impl U256 {
    pub const ZERO: U256 = U256 { limbs: [0; 4] };
    pub const MAX: U256 = U256 {
        limbs: [u64::MAX; 4],
    };

    pub fn from_u64(v: u64) -> U256 {
        U256 {
            limbs: [v, 0, 0, 0],
        }
    }

    pub fn is_zero(&self) -> bool {
        self.limbs == [0u64; 4]
    }

    /// Interpret 32 big-endian bytes (e.g. a numeric block target) as a U256.
    pub fn from_be_bytes(b: &[u8; 32]) -> U256 {
        let mut limbs = [0u64; 4];
        for i in 0..4 {
            let mut limb = [0u8; 8];
            limb.copy_from_slice(&b[24 - i * 8..32 - i * 8]);
            limbs[i] = u64::from_be_bytes(limb);
        }
        U256 { limbs }
    }

    pub fn to_be_bytes(&self) -> [u8; 32] {
        let mut out = [0u8; 32];
        for i in 0..4 {
            out[24 - i * 8..32 - i * 8].copy_from_slice(&self.limbs[i].to_be_bytes());
        }
        out
    }

    /// Number of significant bits (0 for zero).
    pub fn bit_length(&self) -> u32 {
        for i in (0..4).rev() {
            if self.limbs[i] != 0 {
                return i as u32 * 64 + (64 - self.limbs[i].leading_zeros());
            }
        }
        0
    }

    /// Multiply by a u64, saturating to MAX on 256-bit overflow.
    #[allow(clippy::needless_range_loop)] // index mirrors the limb position
    pub fn mul_u64(&self, m: u64) -> U256 {
        let mut out = [0u64; 4];
        let mut carry = 0u128;
        for i in 0..4 {
            let t = self.limbs[i] as u128 * m as u128 + carry;
            out[i] = t as u64;
            carry = t >> 64;
        }
        if carry != 0 {
            return U256::MAX;
        }
        U256 { limbs: out }
    }

    /// Divide by a non-zero u64 (panics on divide-by-zero, like integer `/`).
    pub fn div_u64(&self, d: u64) -> U256 {
        assert!(d != 0, "U256 divide by zero");
        let mut q = [0u64; 4];
        let mut rem: u128 = 0;
        for i in (0..4).rev() {
            let acc = (rem << 64) | self.limbs[i] as u128;
            q[i] = (acc / d as u128) as u64;
            rem = acc % d as u128;
        }
        U256 { limbs: q }
    }

    fn shl_bits(&self, n: u32) -> U256 {
        if n >= 256 {
            return U256::ZERO;
        }
        let word = (n / 64) as usize;
        let bit = n % 64;
        let mut out = [0u64; 4];
        for i in (0..4).rev() {
            if i >= word {
                let mut v = self.limbs[i - word] << bit;
                if bit != 0 && i > word {
                    v |= self.limbs[i - word - 1] >> (64 - bit);
                }
                out[i] = v;
            }
        }
        U256 { limbs: out }
    }

    /// Decode Bitcoin's compact "nBits" target encoding.
    ///
    /// Returns an error when the high bit is set (a negative target, which is
    /// never valid for proof-of-work) so callers can reject the header outright.
    pub fn from_compact(bits: u32) -> Result<U256, CompactError> {
        let exponent = bits >> 24;
        let mantissa = bits & 0x007f_ffff;
        if bits & 0x0080_0000 != 0 {
            return Err(CompactError::NegativeTarget);
        }
        if mantissa == 0 {
            return Ok(U256::ZERO);
        }
        let value = if exponent <= 3 {
            U256::from_u64(mantissa as u64).div_u64(1u64 << (8 * (3 - exponent)))
        } else {
            let shift = 8 * (exponent - 3);
            if shift + (32 - mantissa.leading_zeros()) > 256 {
                return Err(CompactError::Overflow);
            }
            U256::from_u64(mantissa as u64).shl_bits(shift)
        };
        Ok(value)
    }

    /// Encode as Bitcoin's compact "nBits". Mirror of [`from_compact`]; used to
    /// check that a recomputed retarget equals the value claimed in a header.
    pub fn to_compact(&self) -> u32 {
        let mut size = self.bit_length().div_ceil(8);
        let mut compact = if size <= 3 {
            (self.limbs[0] << (8 * (3 - size))) as u32
        } else {
            let shifted = self.shr_bits(8 * (size - 3));
            shifted.limbs[0] as u32
        };
        // If the top bit of the 3-byte mantissa is set, it would read as
        // negative, so push one byte higher.
        if compact & 0x0080_0000 != 0 {
            compact >>= 8;
            size += 1;
        }
        compact | (size << 24)
    }

    #[allow(clippy::needless_range_loop)] // index also drives self.limbs[i + word]
    fn shr_bits(&self, n: u32) -> U256 {
        if n >= 256 {
            return U256::ZERO;
        }
        let word = (n / 64) as usize;
        let bit = n % 64;
        let mut out = [0u64; 4];
        for i in 0..4 {
            if i + word < 4 {
                let mut v = self.limbs[i + word] >> bit;
                if bit != 0 && i + word + 1 < 4 {
                    v |= self.limbs[i + word + 1] << (64 - bit);
                }
                out[i] = v;
            }
        }
        U256 { limbs: out }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CompactError {
    #[error("negative target (high bit set in nBits)")]
    NegativeTarget,
    #[error("target overflows 256 bits")]
    Overflow,
}

impl PartialOrd for U256 {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for U256 {
    fn cmp(&self, other: &Self) -> Ordering {
        for i in (0..4).rev() {
            match self.limbs[i].cmp(&other.limbs[i]) {
                Ordering::Equal => continue,
                ord => return ord,
            }
        }
        Ordering::Equal
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn max_target_compact_roundtrip() {
        // 0x1d00ffff is Bitcoin's maximum target (difficulty 1).
        let t = U256::from_compact(0x1d00_ffff).unwrap();
        // 0xffff * 256^(0x1d-3) == 0xffff << 208 bits == ffff at BE bytes 4..6.
        let expected = {
            let mut b = [0u8; 32];
            b[4] = 0xff;
            b[5] = 0xff;
            U256::from_be_bytes(&b)
        };
        assert_eq!(t, expected);
        assert_eq!(t.to_compact(), 0x1d00_ffff);
    }

    #[test]
    fn real_block_bits_roundtrip() {
        // A real post-retarget value from mainnet (block 100,000 era).
        for &bits in &[0x1b04_864cu32, 0x1700_9d2au32, 0x1d00_ffffu32] {
            let t = U256::from_compact(bits).unwrap();
            assert_eq!(t.to_compact(), bits, "roundtrip failed for {bits:#x}");
        }
    }

    #[test]
    fn rejects_negative_target() {
        assert_eq!(
            U256::from_compact(0x0080_0000 | 0x1d00_0000),
            Err(CompactError::NegativeTarget)
        );
    }

    #[test]
    fn mul_div_inverse() {
        let t = U256::from_compact(0x1b04_864c).unwrap();
        assert_eq!(t.mul_u64(4).div_u64(4), t);
    }

    #[test]
    fn ordering() {
        let small = U256::from_u64(5);
        let big = U256::from_u64(u64::MAX).mul_u64(3);
        assert!(small < big);
        assert!(big > small);
        assert_eq!(small.cmp(&small), Ordering::Equal);
    }
}
