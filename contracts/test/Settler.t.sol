// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {stdJson} from "forge-std/StdJson.sol";
import {CheckpointRegistry} from "../src/CheckpointRegistry.sol";
import {Settler} from "../src/Settler.sol";

/// @notice State-machine tests for the Settler, independent of Bitcoin proofs:
/// opening, bonding, the challenge window, finalize and refund transitions.
contract SettlerTest is Test {
    using stdJson for string;

    CheckpointRegistry internal registry;
    Settler internal settler;
    bytes32 internal cp;
    /// A structurally well-formed package (claim now validates structure).
    bytes internal validPkg;

    address internal solver = address(0x5011);
    address internal beneficiary = address(0xBEEF);
    address internal claimer = address(0xC1A1);

    bytes internal script = hex"0014aabbccdd";
    uint64 internal constant WINDOW = 1000;
    uint256 internal constant ASSET = 5 ether;
    uint256 internal constant BOND = 1 ether;

    function setUp() public {
        registry = new CheckpointRegistry(address(this));
        settler = new Settler(registry, WINDOW, true, 0, 1209600, 2016);
        cp = keccak256("cp");
        uint32[11] memory recents; // zeros: these tests don't exercise MTP
        registry.setCheckpoint(cp, 100, bytes32(uint256(1)), 0x207fffff, 0, 0, recents);
        validPkg = vm.readFile("test/vectors.json").readBytes(".cases.valid.package");
        vm.deal(solver, 100 ether);
        vm.deal(claimer, 100 ether);
    }

    function _open() internal returns (uint256 id) {
        vm.prank(solver);
        id = settler.openOrder{value: ASSET}(
            beneficiary, cp, script, 250000, 6, uint64(block.timestamp + 1 days), BOND
        );
    }

    function test_open_revertsOnZeroAmount() public {
        vm.prank(solver);
        vm.expectRevert(Settler.ZeroAmount.selector);
        settler.openOrder{value: 0}(
            beneficiary, cp, script, 250000, 6, uint64(block.timestamp + 1 days), BOND
        );
    }

    function test_open_revertsOnEmptyScript() public {
        vm.prank(solver);
        vm.expectRevert(Settler.EmptyScript.selector);
        settler.openOrder{value: ASSET}(
            beneficiary, cp, hex"", 250000, 6, uint64(block.timestamp + 1 days), BOND
        );
    }

    function test_open_revertsOnUnknownCheckpoint() public {
        vm.prank(solver);
        vm.expectRevert(
            abi.encodeWithSelector(CheckpointRegistry.UnknownCheckpoint.selector, keccak256("nope"))
        );
        settler.openOrder{value: ASSET}(
            beneficiary, keccak256("nope"), script, 250000, 6, uint64(block.timestamp + 1 days), BOND
        );
    }

    function test_open_enforcesUniqueScript() public {
        _open();
        vm.prank(solver);
        vm.expectRevert(Settler.ScriptAlreadyUsed.selector);
        settler.openOrder{value: ASSET}(
            beneficiary, cp, script, 250000, 6, uint64(block.timestamp + 1 days), BOND
        );
    }

    function test_claim_revertsOnWrongBond() public {
        uint256 id = _open();
        vm.prank(claimer);
        vm.expectRevert(abi.encodeWithSelector(Settler.WrongBond.selector, 0.5 ether, BOND));
        settler.claim{value: 0.5 ether}(id, hex"abcd");
    }

    function test_claim_revertsIfNotOpen() public {
        uint256 id = _open();
        vm.prank(claimer);
        settler.claim{value: BOND}(id, validPkg);
        // second claim on a Claimed order
        vm.prank(claimer);
        vm.expectRevert(
            abi.encodeWithSelector(Settler.BadStatus.selector, Settler.Status.Claimed, Settler.Status.Open)
        );
        settler.claim{value: BOND}(id, validPkg);
    }

    function test_finalize_revertsBeforeWindow() public {
        uint256 id = _open();
        vm.prank(claimer);
        settler.claim{value: BOND}(id, validPkg);
        vm.expectRevert(Settler.WindowNotElapsed.selector);
        settler.finalize(id);
    }

    function test_finalize_paysBeneficiaryAndReturnsBond() public {
        uint256 id = _open();
        vm.prank(claimer);
        settler.claim{value: BOND}(id, validPkg);

        vm.warp(block.timestamp + WINDOW + 1);
        uint256 benBefore = beneficiary.balance;
        uint256 claimerBefore = claimer.balance;
        settler.finalize(id);

        assertEq(beneficiary.balance, benBefore + ASSET, "asset to beneficiary");
        assertEq(claimer.balance, claimerBefore + BOND, "bond returned");
        assertEq(uint8(settler.statusOf(id)), uint8(Settler.Status.Finalized));
    }

    function test_refund_revertsBeforeExpiry() public {
        uint256 id = _open();
        vm.expectRevert(Settler.NotExpired.selector);
        settler.refundExpired(id);
    }

    function test_refund_returnsAssetToSolverAfterExpiry() public {
        uint256 id = _open();
        vm.warp(block.timestamp + 2 days);
        uint256 solverBefore = solver.balance;
        settler.refundExpired(id);
        assertEq(solver.balance, solverBefore + ASSET, "asset refunded to solver");
        assertEq(uint8(settler.statusOf(id)), uint8(Settler.Status.Refunded));
    }

    function test_refund_revertsWhenClaimed() public {
        uint256 id = _open();
        vm.prank(claimer);
        settler.claim{value: BOND}(id, validPkg);
        vm.warp(block.timestamp + 2 days);
        // A claimed order is not refundable via the Open path.
        vm.expectRevert(
            abi.encodeWithSelector(Settler.BadStatus.selector, Settler.Status.Claimed, Settler.Status.Open)
        );
        settler.refundExpired(id);
    }

    function test_challenge_revertsAfterWindow() public {
        uint256 id = _open();
        vm.prank(claimer);
        settler.claim{value: BOND}(id, validPkg);
        vm.warp(block.timestamp + WINDOW + 1);
        vm.expectRevert(Settler.WindowElapsed.selector);
        settler.challengeConfirmations(id, validPkg);
    }

    function test_challenge_revertsOnCommitmentMismatch() public {
        uint256 id = _open();
        vm.prank(claimer);
        settler.claim{value: BOND}(id, validPkg);
        // Different bytes than committed -> treated as no fraud proven.
        vm.expectRevert(Settler.NoFraudProven.selector);
        settler.challengeConfirmations(id, hex"abcdef");
    }
}
