//! Consensus parameters per Bitcoin network.
//!
//! Keystone v1 cares about exactly two: `mainnet` (where real BTC value lives)
//! and `regtest` (the deterministic environment the end-to-end harness drives,
//! chosen over signet precisely because it has no special block-signing rules).

use crate::u256::U256;

#[derive(Debug, Clone)]
pub struct Params {
    /// The easiest allowed target (largest numeric value a block hash may have).
    pub pow_limit: U256,
    /// Compact encoding of `pow_limit`, i.e. the `nBits` of a min-difficulty block.
    pub pow_limit_bits: u32,
    /// Desired seconds per retarget window (mainnet: two weeks).
    pub pow_target_timespan: u64,
    /// Desired seconds between blocks (mainnet: ten minutes).
    pub pow_target_spacing: u64,
    /// Regtest disables retargeting: difficulty is pinned to `pow_limit` forever.
    pub no_retargeting: bool,
}

impl Params {
    pub fn mainnet() -> Params {
        Params {
            pow_limit: U256::from_compact(0x1d00_ffff).expect("valid"),
            pow_limit_bits: 0x1d00_ffff,
            pow_target_timespan: 14 * 24 * 60 * 60,
            pow_target_spacing: 10 * 60,
            no_retargeting: false,
        }
    }

    pub fn regtest() -> Params {
        Params {
            pow_limit: U256::from_compact(0x207f_ffff).expect("valid"),
            pow_limit_bits: 0x207f_ffff,
            pow_target_timespan: 14 * 24 * 60 * 60,
            pow_target_spacing: 10 * 60,
            no_retargeting: true,
        }
    }

    /// Number of blocks per retarget window (2016 on mainnet).
    pub fn retarget_interval(&self) -> u32 {
        (self.pow_target_timespan / self.pow_target_spacing) as u32
    }
}
