//! Header-chain validation: linkage, per-block proof-of-work, the 2016-block
//! difficulty retarget, and the median-time-past rule.
//!
//! Keystone v1 verifies a contiguous run of headers extending forward from a
//! trusted [`Checkpoint`]. The checkpoint supplies the small amount of context
//! the consensus rules need to look "backward" past its own height: the target
//! in force, the timestamp that began the current difficulty epoch, and the
//! recent timestamps that feed median-time-past.

use crate::hash::Hash256;
use crate::header::{BlockHeader, HeaderError};
use crate::params::Params;
use crate::u256::U256;

/// A trusted starting point. In v1 this is set manually (the "manual checkpoint
/// registry"); the honesty of this value is one of v1's trust assumptions.
#[derive(Debug, Clone)]
pub struct Checkpoint {
    pub height: u32,
    pub block_hash: Hash256,
    /// Compact target (`nBits`) of the checkpoint block.
    pub bits: u32,
    /// Timestamp of the checkpoint block itself.
    pub time: u32,
    /// Timestamp of the first block of the difficulty epoch containing `height`
    /// (the block at `floor(height / interval) * interval`). Needed to validate
    /// the next retarget. Ignored on no-retargeting networks.
    pub epoch_start_time: u32,
    /// Up to the 11 timestamps immediately preceding and including the
    /// checkpoint, oldest-first. Feeds the median-time-past rule.
    pub recent_timestamps: Vec<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ChainError {
    #[error("header {height} invalid: {source}")]
    Header { height: u32, source: HeaderError },
    #[error(
        "header {height} does not link to previous block (expected prev {expected}, got {got})"
    )]
    BadLinkage {
        height: u32,
        expected: Hash256,
        got: Hash256,
    },
    #[error(
        "header {height} has wrong difficulty: expected nBits {expected:#010x}, got {got:#010x}"
    )]
    WrongBits {
        height: u32,
        expected: u32,
        got: u32,
    },
    #[error("header {height} timestamp {time} is not greater than median-time-past {mtp}")]
    TimeTooOld { height: u32, time: u32, mtp: u32 },
}

/// The validated tip after connecting a run of headers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainTip {
    pub height: u32,
    pub hash: Hash256,
    /// `(height, hash)` for every header connected in this call, in order.
    pub connected: Vec<(u32, Hash256)>,
}

/// Bitcoin's retarget formula: scale the old target by how far the realized
/// window deviated from the intended one, clamped to a 4x move in either
/// direction and capped at the network's easiest target.
pub fn calculate_next_target(params: &Params, old_target: U256, actual_timespan: u64) -> U256 {
    let min = params.pow_target_timespan / 4;
    let max = params.pow_target_timespan * 4;
    let clamped = actual_timespan.clamp(min, max);

    let mut next = old_target
        .mul_u64(clamped)
        .div_u64(params.pow_target_timespan);
    if next > params.pow_limit {
        next = params.pow_limit;
    }
    next
}

fn median_time_past(timestamps: &[u32]) -> u32 {
    if timestamps.is_empty() {
        return 0;
    }
    let mut sorted: Vec<u32> = timestamps.to_vec();
    sorted.sort_unstable();
    sorted[sorted.len() / 2]
}

/// Internal walking state, seeded from the checkpoint and advanced per header.
struct Walker {
    height: u32,
    prev_hash: Hash256,
    prev_bits: u32,
    prev_time: u32,
    epoch_start_time: u32,
    recent: Vec<u32>,
}

impl Walker {
    /// The `nBits` a block at `self.height + 1` is required to carry.
    fn expected_bits(&self, params: &Params) -> u32 {
        if params.no_retargeting {
            return params.pow_limit_bits;
        }
        let height = self.height + 1;
        if height.is_multiple_of(params.retarget_interval()) {
            let old_target = U256::from_compact(self.prev_bits).expect("prev bits validated");
            let actual = self.prev_time as u64 - self.epoch_start_time as u64;
            calculate_next_target(params, old_target, actual).to_compact()
        } else {
            self.prev_bits
        }
    }
}

/// Verify `headers` as a contiguous extension of `checkpoint`. Returns the new
/// tip, or the first rule violated. An empty `headers` slice yields the
/// checkpoint as the tip.
pub fn verify_headers(
    params: &Params,
    checkpoint: &Checkpoint,
    headers: &[BlockHeader],
) -> Result<ChainTip, ChainError> {
    let mut w = Walker {
        height: checkpoint.height,
        prev_hash: checkpoint.block_hash,
        prev_bits: checkpoint.bits,
        prev_time: checkpoint.time,
        epoch_start_time: checkpoint.epoch_start_time,
        recent: {
            // Keep at most the 11 most recent, oldest-first.
            let mut r = checkpoint.recent_timestamps.clone();
            let n = r.len();
            if n > 11 {
                r.drain(0..n - 11);
            }
            r
        },
    };

    let mut connected = Vec::with_capacity(headers.len());

    for header in headers {
        let height = w.height + 1;

        // 1. Linkage: this block must build on the current tip.
        if header.prev_blockhash != w.prev_hash {
            return Err(ChainError::BadLinkage {
                height,
                expected: w.prev_hash,
                got: header.prev_blockhash,
            });
        }

        // 2. Difficulty: the committed target must be exactly what the rules
        //    demand for this height (retarget on boundaries, else unchanged).
        let expected_bits = w.expected_bits(params);
        if header.bits != expected_bits {
            return Err(ChainError::WrongBits {
                height,
                expected: expected_bits,
                got: header.bits,
            });
        }

        // 3. Proof-of-work: the hash must actually meet that target.
        header
            .check_pow()
            .map_err(|source| ChainError::Header { height, source })?;

        // 4. Median-time-past: timestamp must exceed the median of the last 11.
        let mtp = median_time_past(&w.recent);
        if header.time <= mtp {
            return Err(ChainError::TimeTooOld {
                height,
                time: header.time,
                mtp,
            });
        }

        // Connected. Advance state.
        let hash = header.block_hash();
        if !params.no_retargeting && height.is_multiple_of(params.retarget_interval()) {
            // This block begins a new difficulty epoch.
            w.epoch_start_time = header.time;
        }
        w.recent.push(header.time);
        if w.recent.len() > 11 {
            w.recent.remove(0);
        }
        w.height = height;
        w.prev_hash = hash;
        w.prev_bits = header.bits;
        w.prev_time = header.time;
        connected.push((height, hash));
    }

    Ok(ChainTip {
        height: w.height,
        hash: w.prev_hash,
        connected,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retarget_clamps_up_to_pow_limit() {
        // The real first-epoch timespan (~23.8 days) wants easier difficulty,
        // which exceeds pow_limit and clamps back to it.
        let p = Params::mainnet();
        let old = U256::from_compact(0x1d00_ffff).unwrap();
        let actual = 1_233_061_996u64 - 1_231_006_505u64; // block 2015 - genesis
        let next = calculate_next_target(&p, old, actual);
        assert_eq!(next.to_compact(), 0x1d00_ffff);
    }

    #[test]
    fn retarget_exactly_on_target_is_unchanged() {
        let p = Params::mainnet();
        // Use a target below pow_limit so it is not clamped.
        let old = U256::from_compact(0x1b04_864c).unwrap();
        let next = calculate_next_target(&p, old, p.pow_target_timespan);
        assert_eq!(next.to_compact(), 0x1b04_864c);
    }

    #[test]
    fn faster_blocks_raise_difficulty() {
        let p = Params::mainnet();
        let old = U256::from_compact(0x1b04_864c).unwrap();
        // Half the intended time -> target halves -> difficulty doubles.
        let next = calculate_next_target(&p, old, p.pow_target_timespan / 2);
        assert!(next < old);
    }

    #[test]
    fn median_of_eleven() {
        let ts = [10u32, 1, 5, 9, 3, 7, 11, 2, 8, 4, 6];
        assert_eq!(median_time_past(&ts), 6);
    }

    #[test]
    fn regtest_never_retargets_within_alpha_scope() {
        // The alpha (and the differential vectors / harness) run on regtest,
        // which never retargets — so the contract's constant-difficulty
        // `challengeBits` assumption is always valid here, and the full mainnet
        // retarget rule (a MAINNET-PREREQUISITE) is never exercised in scope.
        assert!(Params::regtest().no_retargeting);
    }
}
