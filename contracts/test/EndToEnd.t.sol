// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {stdJson} from "forge-std/StdJson.sol";
import {CheckpointRegistry} from "../src/CheckpointRegistry.sol";
import {Settler} from "../src/Settler.sol";

/// @notice The end-to-end slice the design doc calls "the first thing that
/// works end to end", expressed against the real EVM with proof packages built
/// and self-validated by the Rust reference. Four scenarios, one per `test_`:
///   A. happy path settles,
///   B. a false (under-confirmed) claim is defeated,
///   C. an expired order refunds the solver,
///   D. an underpaying claim is rejected.
///
/// (`crates/harness` drives these same flows against a standalone anvil via
/// cast — the production-shaped driver. This test is the in-process, one-command
/// equivalent.)
contract EndToEndTest is Test {
    using stdJson for string;

    CheckpointRegistry internal registry;
    Settler internal settler;
    string internal json;
    bytes32 internal cp;
    bytes internal script;
    uint64 internal minSats;
    uint32 internal confs;

    uint64 internal constant WINDOW = 100;
    uint256 internal constant ASSET = 1 ether;
    uint256 internal constant BOND = 0.1 ether;

    address internal solver = address(0x5011);
    address internal claimer = address(0xC1A1);
    address internal challenger = address(0xCdEf);
    address internal beneficiary = address(0xBEEF);

    function setUp() public {
        registry = new CheckpointRegistry(address(this));
        settler = new Settler(registry, WINDOW, true, 0, 1209600, 2016);

        json = vm.readFile("test/vectors.json");
        cp = keccak256("anchor");
        uint32[11] memory recents;
        uint256[] memory a = json.readUintArray(".recentTimestamps");
        for (uint256 i = 0; i < 11; i++) {
            recents[i] = uint32(a[i]);
        }
        registry.setCheckpoint(
            cp,
            uint32(json.readUint(".anchorHeight")),
            json.readBytes32(".anchorHash"),
            uint32(json.readUint(".anchorBits")),
            uint32(json.readUint(".anchorTime")),
            uint32(json.readUint(".epochStartTime")),
            recents
        );
        script = json.readBytes(".script");
        minSats = uint64(json.readUint(".minAmountSats"));
        confs = uint32(json.readUint(".requiredConfs"));

        vm.deal(solver, 100 ether);
        vm.deal(claimer, 100 ether);
        vm.deal(challenger, 100 ether);
    }

    function _pkg(string memory name) internal view returns (bytes memory) {
        return json.readBytes(string.concat(".cases.", name, ".package"));
    }

    function _open() internal returns (uint256 id) {
        vm.prank(solver);
        id = settler.openOrder{value: ASSET}(
            beneficiary, cp, script, minSats, confs, uint64(block.timestamp + 1 days), BOND
        );
    }

    /// A. Lock -> payment -> claim -> window passes -> asset to beneficiary.
    function test_A_happyPath_settles() public {
        uint256 id = _open();
        vm.prank(claimer);
        settler.claim{value: BOND}(id, _pkg("valid"));

        vm.warp(block.timestamp + WINDOW + 1);
        uint256 benBefore = beneficiary.balance;
        uint256 claimerBefore = claimer.balance;
        settler.finalize(id);

        assertEq(beneficiary.balance, benBefore + ASSET, "asset released to beneficiary");
        assertEq(claimer.balance, claimerBefore + BOND, "bond returned to honest claimer");
        assertEq(uint8(settler.statusOf(id)), uint8(Settler.Status.Finalized));
    }

    /// B. A false (under-confirmed) claim is defeated; bond to challenger.
    function test_B_falseClaim_defeated() public {
        uint256 id = _open();
        vm.prank(claimer);
        settler.claim{value: BOND}(id, _pkg("confirmations"));

        uint256 challBefore = challenger.balance;
        vm.prank(challenger);
        settler.challengeConfirmations(id, _pkg("confirmations"));

        assertEq(challenger.balance, challBefore + BOND, "bond slashed to challenger");
        assertEq(uint8(settler.statusOf(id)), uint8(Settler.Status.Open), "order reopened");
    }

    /// C. No valid claim; after expiry the solver reclaims the asset.
    function test_C_expiredOrder_refundsSolver() public {
        uint256 id = _open();
        vm.warp(block.timestamp + 2 days);
        uint256 solverBefore = solver.balance;
        settler.refundExpired(id);
        assertEq(solver.balance, solverBefore + ASSET, "asset refunded to solver");
        assertEq(uint8(settler.statusOf(id)), uint8(Settler.Status.Refunded));
    }

    /// D. An underpaying claim is rejected via the payment challenge.
    function test_D_insufficientPayment_rejected() public {
        uint256 id = _open();
        vm.prank(claimer);
        settler.claim{value: BOND}(id, _pkg("payment"));

        vm.prank(challenger);
        settler.challengePayment(id, _pkg("payment"), script);
        assertEq(uint8(settler.statusOf(id)), uint8(Settler.Status.Open), "underpaying claim defeated");
    }
}
