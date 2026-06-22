// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {stdJson} from "forge-std/StdJson.sol";
import {CheckpointRegistry} from "../src/CheckpointRegistry.sol";
import {Settler} from "../src/Settler.sol";

/// @notice Differential tests: the bytes here are produced and self-validated
/// by the Rust reference (`cargo run --example gen_vectors`). The on-chain
/// verifier must agree — a valid package survives every challenge and
/// finalizes; each fraud package is defeated by exactly its matching challenge.
contract DifferentialTest is Test {
    using stdJson for string;

    CheckpointRegistry internal registry;
    Settler internal settler;
    string internal json;
    bytes32 internal checkpointId;

    bytes internal script;
    uint64 internal minSats;
    uint32 internal confs;

    // Mainnet retarget fixture: a Settler configured with mainnet difficulty
    // params (no_retargeting = false) and the mainnet checkpoint at height 2015.
    Settler internal mSettler;
    bytes32 internal mCp;
    bytes internal mScript;
    uint64 internal mMinSats;
    uint32 internal mConfs;
    uint256 internal constant MAINNET_POW_LIMIT =
        0x00000000FFFF0000000000000000000000000000000000000000000000000000;

    uint64 internal constant WINDOW = 1000;
    uint256 internal constant ASSET = 5 ether;
    uint256 internal constant BOND = 1 ether;
    address internal constant BENEFICIARY = address(0xBEEF);

    function setUp() public {
        registry = new CheckpointRegistry(address(this));
        settler = new Settler(registry, WINDOW, true, 0, 1209600, 2016);

        json = vm.readFile("test/vectors.json");
        bytes32 anchorHash = json.readBytes32(".anchorHash");
        uint32 anchorBits = uint32(json.readUint(".anchorBits"));
        script = json.readBytes(".script");
        minSats = uint64(json.readUint(".minAmountSats"));
        confs = uint32(json.readUint(".requiredConfs"));

        checkpointId = keccak256("regtest-100");
        registry.setCheckpoint(
            checkpointId,
            uint32(json.readUint(".anchorHeight")),
            anchorHash,
            anchorBits,
            uint32(json.readUint(".anchorTime")),
            uint32(json.readUint(".epochStartTime")),
            _recents(".recentTimestamps")
        );

        // Mainnet retarget setup.
        mSettler = new Settler(registry, WINDOW, false, MAINNET_POW_LIMIT, 1209600, 2016);
        mCp = keccak256("mainnet-2015");
        registry.setCheckpoint(
            mCp,
            uint32(json.readUint(".mainnet.anchorHeight")),
            json.readBytes32(".mainnet.anchorHash"),
            uint32(json.readUint(".mainnet.anchorBits")),
            uint32(json.readUint(".mainnet.anchorTime")),
            uint32(json.readUint(".mainnet.epochStartTime")),
            _recents(".mainnet.recentTimestamps")
        );
        mScript = json.readBytes(".mainnet.script");
        mMinSats = uint64(json.readUint(".mainnet.minAmountSats"));
        mConfs = uint32(json.readUint(".mainnet.requiredConfs"));
    }

    function _recents(string memory path) internal view returns (uint32[11] memory r) {
        uint256[] memory a = json.readUintArray(path);
        for (uint256 i = 0; i < 11; i++) {
            r[i] = uint32(a[i]);
        }
    }

    function _mpkg(string memory name) internal view returns (bytes memory) {
        return json.readBytes(string.concat(".mainnet.cases.", name, ".package"));
    }

    function _mainnetOpenClaim(bytes memory pkg) internal returns (uint256 id) {
        id = mSettler.openOrder{value: ASSET}(
            BENEFICIARY, mCp, mScript, mMinSats, mConfs, uint64(block.timestamp + 1 days), BOND
        );
        mSettler.claim{value: BOND}(id, pkg);
    }

    receive() external payable {}

    // ---- helpers ---------------------------------------------------------

    function _pkg(string memory name) internal view returns (bytes memory) {
        return json.readBytes(string.concat(".cases.", name, ".package"));
    }

    function _index(string memory name) internal view returns (uint256) {
        return uint256(json.readInt(string.concat(".cases.", name, ".headerIndex")));
    }

    function _openAndClaim(bytes memory package) internal returns (uint256 id) {
        id = settler.openOrder{value: ASSET}(
            BENEFICIARY, checkpointId, script, minSats, confs, uint64(block.timestamp + 1 days), BOND
        );
        settler.claim{value: BOND}(id, package);
    }

    // ---- valid path ------------------------------------------------------

    function test_validClaim_survivesEveryChallengeAndFinalizes() public {
        bytes memory pkg = _pkg("valid");
        uint256 id = _openAndClaim(pkg);

        // No challenge can find fraud in an honest package.
        vm.expectRevert(Settler.NoFraudProven.selector);
        settler.challengePow(id, pkg, 0);
        vm.expectRevert(Settler.NoFraudProven.selector);
        settler.challengeLinkage(id, pkg, 0);
        vm.expectRevert(Settler.NoFraudProven.selector);
        settler.challengeBits(id, pkg, 0);
        vm.expectRevert(Settler.NoFraudProven.selector);
        settler.challengeConfirmations(id, pkg);
        vm.expectRevert(Settler.NoFraudProven.selector);
        settler.challengeMerkle(id, pkg);
        vm.expectRevert(Settler.NoFraudProven.selector);
        settler.challengePayment(id, pkg, script);

        // Window passes; the asset releases to the beneficiary.
        vm.warp(block.timestamp + WINDOW + 1);
        uint256 beforeBal = BENEFICIARY.balance;
        settler.finalize(id);
        assertEq(BENEFICIARY.balance, beforeBal + ASSET, "beneficiary paid");
        assertEq(uint8(settler.statusOf(id)), uint8(Settler.Status.Finalized));
    }

    // ---- fraud paths: each defeated by its matching challenge ------------

    function _assertDefeated(uint256 id) internal view {
        // Order reopens and the challenger (this contract) receives the bond.
        assertEq(uint8(settler.statusOf(id)), uint8(Settler.Status.Open), "reopened");
    }

    function test_powFraud_defeated() public {
        bytes memory pkg = _pkg("pow");
        uint256 id = _openAndClaim(pkg);
        uint256 balBefore = address(this).balance;
        settler.challengePow(id, pkg, _index("pow"));
        assertEq(address(this).balance, balBefore + BOND, "bond to challenger");
        _assertDefeated(id);
    }

    function test_linkageFraud_defeated() public {
        bytes memory pkg = _pkg("linkage");
        uint256 id = _openAndClaim(pkg);
        settler.challengeLinkage(id, pkg, _index("linkage"));
        _assertDefeated(id);
    }

    function test_bitsFraud_defeated() public {
        bytes memory pkg = _pkg("bits");
        uint256 id = _openAndClaim(pkg);
        settler.challengeBits(id, pkg, _index("bits"));
        _assertDefeated(id);
    }

    function test_confirmationsFraud_defeated() public {
        bytes memory pkg = _pkg("confirmations");
        uint256 id = _openAndClaim(pkg);
        settler.challengeConfirmations(id, pkg);
        _assertDefeated(id);
    }

    function test_merkleFraud_defeated() public {
        bytes memory pkg = _pkg("merkle");
        uint256 id = _openAndClaim(pkg);
        settler.challengeMerkle(id, pkg);
        _assertDefeated(id);
    }

    function test_paymentFraud_defeated() public {
        bytes memory pkg = _pkg("payment");
        uint256 id = _openAndClaim(pkg);
        settler.challengePayment(id, pkg, script);
        _assertDefeated(id);
    }

    // ---- a fraud package cannot be defeated by the WRONG challenge -------

    function test_paymentFraud_notCaughtByMerkleChallenge() public {
        // The payment-fraud package has a valid chain and valid Merkle proof;
        // only the payment check exposes it. A merkle challenge must fail.
        bytes memory pkg = _pkg("payment");
        uint256 id = _openAndClaim(pkg);
        vm.expectRevert(Settler.NoFraudProven.selector);
        settler.challengeMerkle(id, pkg);
    }

    // ---- PR1 fixes: SegWit canonicity, Merkle shape, MTP -----------------

    function test_validSegwit_finalizes() public {
        bytes memory pkg = _pkg("valid_segwit");
        uint256 id = _openAndClaim(pkg);
        vm.warp(block.timestamp + WINDOW + 1);
        uint256 beforeBal = BENEFICIARY.balance;
        settler.finalize(id);
        assertEq(BENEFICIARY.balance, beforeBal + ASSET, "segwit-origin payment settles");
    }

    function test_segwitWireTxBytes_defeatedByMerkle() public {
        // Wire bytes hash to the wtxid, not the txid -> Merkle root mismatch.
        bytes memory pkg = _pkg("segwit_wire_txbytes");
        uint256 id = _openAndClaim(pkg);
        settler.challengeMerkle(id, pkg);
        assertEq(uint8(settler.statusOf(id)), uint8(Settler.Status.Open));
    }

    function test_merkleBadDepth_defeated() public {
        bytes memory pkg = _pkg("merkle_bad_depth");
        uint256 id = _openAndClaim(pkg);
        settler.challengeMerkle(id, pkg);
        assertEq(uint8(settler.statusOf(id)), uint8(Settler.Status.Open));
    }

    function test_merkleForgedDuplicate_defeated() public {
        bytes memory pkg = _pkg("merkle_forged_duplicate");
        uint256 id = _openAndClaim(pkg);
        settler.challengeMerkle(id, pkg);
        assertEq(uint8(settler.statusOf(id)), uint8(Settler.Status.Open));
    }

    function test_mtpViolation_defeatedByTimestamp() public {
        bytes memory pkg = _pkg("mtp_violation");
        uint256 id = _openAndClaim(pkg);
        settler.challengeTimestamp(id, pkg, _index("mtp_violation"));
        assertEq(uint8(settler.statusOf(id)), uint8(Settler.Status.Open));
    }

    function test_validClaim_survivesTimestampChallenge() public {
        // A valid package must also survive the new timestamp challenge.
        bytes memory pkg = _pkg("valid");
        uint256 id = _openAndClaim(pkg);
        vm.expectRevert(Settler.NoFraudProven.selector);
        settler.challengeTimestamp(id, pkg, 0);
    }

    // ---- mainnet on-chain retarget (crossing the height-2016 boundary) ----

    function test_validRetarget_finalizes() public {
        // Real mainnet chain across the 2016 boundary, boundary header carrying
        // the correct (retargeted) bits. challengeBits must find no fraud, and
        // the order finalizes.
        bytes memory pkg = _mpkg("valid_retarget");
        uint256 id = _mainnetOpenClaim(pkg);
        vm.expectRevert(Settler.NoFraudProven.selector);
        mSettler.challengeBits(id, pkg, 0);

        vm.warp(block.timestamp + WINDOW + 1);
        uint256 beforeBal = BENEFICIARY.balance;
        mSettler.finalize(id);
        assertEq(BENEFICIARY.balance, beforeBal + ASSET, "retarget claim settles");
    }

    function test_forgedRetargetBits_defeated() public {
        // Same chain, boundary header with wrong bits -> defeated by the
        // on-chain retarget computation in challengeBits at the boundary index.
        bytes memory pkg = _mpkg("forged_retarget_bits");
        uint256 id = _mainnetOpenClaim(pkg);
        mSettler.challengeBits(id, pkg, uint256(json.readInt(".mainnet.cases.forged_retarget_bits.headerIndex")));
        assertEq(uint8(mSettler.statusOf(id)), uint8(Settler.Status.Open), "forged retarget defeated");
    }
}
