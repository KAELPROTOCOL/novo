// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {BtcProofLib} from "../src/BtcProofLib.sol";

/// @notice Direct parity of the on-chain retarget arithmetic against the Rust
/// reference's known vectors (`u256::tests::real_block_bits_roundtrip` and
/// `chain::tests`). If `toCompact`/`nextTarget` disagree with Rust here, the
/// whole retarget challenge is wrong.
contract BtcMathTest is Test {
    uint64 internal constant TIMESPAN = 1_209_600;
    uint256 internal constant POW_LIMIT =
        0x00000000FFFF0000000000000000000000000000000000000000000000000000;

    function test_toCompact_roundtrips_real_bits() public pure {
        uint32[3] memory bits = [uint32(0x1d00ffff), uint32(0x1b04864c), uint32(0x17009d2a)];
        for (uint256 i = 0; i < 3; i++) {
            assertEq(BtcProofLib.toCompact(BtcProofLib.targetFromBits(bits[i])), bits[i]);
        }
    }

    function test_nextTarget_block2016_clamps_to_pow_limit() public pure {
        // Real first-epoch span (~23.8 days) wants easier difficulty; exceeds
        // pow_limit and clamps back to it (matches chain.rs retarget test).
        uint64 actual = 1_233_061_996 - 1_231_006_505; // block2015.time - genesis.time
        uint256 next = BtcProofLib.nextTarget(BtcProofLib.targetFromBits(0x1d00ffff), actual, TIMESPAN, POW_LIMIT);
        assertEq(BtcProofLib.toCompact(next), 0x1d00ffff);
    }

    function test_nextTarget_on_target_is_unchanged() public pure {
        uint256 old = BtcProofLib.targetFromBits(0x1b04864c);
        uint256 next = BtcProofLib.nextTarget(old, TIMESPAN, TIMESPAN, POW_LIMIT);
        assertEq(BtcProofLib.toCompact(next), 0x1b04864c);
    }

    function test_nextTarget_faster_blocks_raise_difficulty() public pure {
        uint256 old = BtcProofLib.targetFromBits(0x1b04864c);
        uint256 next = BtcProofLib.nextTarget(old, TIMESPAN / 2, TIMESPAN, POW_LIMIT);
        assertLt(next, old); // lower target == higher difficulty
    }
}
