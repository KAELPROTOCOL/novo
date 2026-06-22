//! Deterministic robustness sweep: the parsers run on attacker-supplied bytes,
//! so on *any* input they must return `Err`, never panic. We drive a wide range
//! of pseudo-random buffers (fixed seeds -> reproducible) through every parser.
//!
//! This is the in-tree, dependency-free counterpart to the coverage-guided
//! fuzzing the project runs in CI; it catches the obvious "panic on garbage"
//! class on every `cargo test`.

use keystone_verifier::header::BlockHeader;
use keystone_verifier::package::ProofPackage;
use keystone_verifier::tx::Transaction;

/// Tiny xorshift64* PRNG — deterministic, no external crates.
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| (self.next() & 0xff) as u8).collect()
    }
}

#[test]
fn parsers_never_panic_on_random_input() {
    let mut rng = Rng(0x1234_5678_9abc_def0);
    for _ in 0..20_000 {
        // Vary length across the interesting ranges for each parser.
        let len = (rng.next() % 200) as usize;
        let buf = rng.bytes(len);

        // None of these may panic; results are simply Ok or Err.
        let _ = BlockHeader::parse(&buf);
        let _ = Transaction::parse(&buf);
        let _ = ProofPackage::decode(&buf);
    }
}

#[test]
fn header_parser_accepts_only_80_bytes() {
    let mut rng = Rng(0xdead_beef_cafe_babe);
    for len in 0..160usize {
        let buf = rng.bytes(len);
        let res = BlockHeader::parse(&buf);
        if len != 80 {
            assert!(res.is_err(), "len {len} should be rejected");
        }
    }
}

#[test]
fn package_decode_handles_huge_length_prefixes() {
    // A length prefix claiming billions of headers must error cleanly (the
    // Reader runs out of bytes), not allocate wildly or panic.
    let mut buf = Vec::new();
    buf.extend_from_slice(&u32::MAX.to_be_bytes()); // num_headers = 4 billion
    buf.extend_from_slice(&[0u8; 80]); // but only one header's worth of bytes
    assert!(ProofPackage::decode(&buf).is_err());
}
