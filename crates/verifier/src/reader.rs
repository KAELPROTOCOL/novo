//! A bounds-checked cursor over a byte slice.
//!
//! Every Bitcoin parser in this crate reads through this type so that a
//! truncated or malicious buffer produces a clean `Err`, never a panic. That
//! property is load-bearing: the verifier runs on attacker-supplied bytes.

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ReadError {
    #[error("unexpected end of input: needed {needed} more bytes at offset {offset}")]
    UnexpectedEof { offset: usize, needed: usize },
    #[error("non-canonical varint encoding")]
    NonCanonicalVarInt,
    #[error("trailing bytes after a structure that should consume the whole buffer")]
    TrailingBytes,
}

pub struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    pub fn new(buf: &'a [u8]) -> Reader<'a> {
        Reader { buf, pos: 0 }
    }

    pub fn position(&self) -> usize {
        self.pos
    }

    pub fn remaining(&self) -> usize {
        self.buf.len() - self.pos
    }

    pub fn is_empty(&self) -> bool {
        self.remaining() == 0
    }

    /// Error unless the entire buffer has been consumed.
    pub fn expect_eof(&self) -> Result<(), ReadError> {
        if self.is_empty() {
            Ok(())
        } else {
            Err(ReadError::TrailingBytes)
        }
    }

    pub fn take(&mut self, n: usize) -> Result<&'a [u8], ReadError> {
        if self.remaining() < n {
            return Err(ReadError::UnexpectedEof {
                offset: self.pos,
                needed: n - self.remaining(),
            });
        }
        let out = &self.buf[self.pos..self.pos + n];
        self.pos += n;
        Ok(out)
    }

    pub fn take_array<const N: usize>(&mut self) -> Result<[u8; N], ReadError> {
        let s = self.take(N)?;
        let mut a = [0u8; N];
        a.copy_from_slice(s);
        Ok(a)
    }

    pub fn u8(&mut self) -> Result<u8, ReadError> {
        Ok(self.take(1)?[0])
    }

    pub fn u16_le(&mut self) -> Result<u16, ReadError> {
        Ok(u16::from_le_bytes(self.take_array()?))
    }

    pub fn u32_le(&mut self) -> Result<u32, ReadError> {
        Ok(u32::from_le_bytes(self.take_array()?))
    }

    pub fn i32_le(&mut self) -> Result<i32, ReadError> {
        Ok(i32::from_le_bytes(self.take_array()?))
    }

    pub fn u64_le(&mut self) -> Result<u64, ReadError> {
        Ok(u64::from_le_bytes(self.take_array()?))
    }

    /// Bitcoin's CompactSize varint. We enforce canonical (shortest) encoding,
    /// matching Bitcoin Core's deserialization, so two byte strings can never
    /// decode to the same logical structure.
    pub fn var_int(&mut self) -> Result<u64, ReadError> {
        let first = self.u8()?;
        let value = match first {
            0x00..=0xfc => first as u64,
            0xfd => {
                let v = self.u16_le()? as u64;
                if v < 0xfd {
                    return Err(ReadError::NonCanonicalVarInt);
                }
                v
            }
            0xfe => {
                let v = self.u32_le()? as u64;
                if v <= 0xffff {
                    return Err(ReadError::NonCanonicalVarInt);
                }
                v
            }
            0xff => {
                let v = self.u64_le()?;
                if v <= 0xffff_ffff {
                    return Err(ReadError::NonCanonicalVarInt);
                }
                v
            }
        };
        Ok(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn varint_canonical_widths() {
        assert_eq!(Reader::new(&[0x00]).var_int().unwrap(), 0);
        assert_eq!(Reader::new(&[0xfc]).var_int().unwrap(), 0xfc);
        assert_eq!(Reader::new(&[0xfd, 0xfd, 0x00]).var_int().unwrap(), 0xfd);
        assert_eq!(
            Reader::new(&[0xfe, 0x00, 0x00, 0x01, 0x00])
                .var_int()
                .unwrap(),
            0x0001_0000
        );
    }

    #[test]
    fn varint_rejects_non_canonical() {
        // 0xfd-prefixed value that fits in one byte.
        assert_eq!(
            Reader::new(&[0xfd, 0x10, 0x00]).var_int(),
            Err(ReadError::NonCanonicalVarInt)
        );
    }

    #[test]
    fn take_past_end_errors() {
        let mut r = Reader::new(&[1, 2, 3]);
        assert!(r.take(4).is_err());
        assert_eq!(r.take(3).unwrap(), &[1, 2, 3]);
        assert!(r.expect_eof().is_ok());
    }
}
