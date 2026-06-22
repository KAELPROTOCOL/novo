// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {BtcProofLib} from "./BtcProofLib.sol";
import {CheckpointRegistry} from "./CheckpointRegistry.sol";

/// @title Settler
/// @notice The optimistic settlement state machine for Keystone v1.
///
/// Flow of one order (a solver fronting an L2 asset against a Bitcoin payment):
///   1. `openOrder`  — the solver locks the asset and binds the order to a
///      *unique* Bitcoin address, an anchor checkpoint, an amount, a
///      confirmation depth, and an expiry.
///   2. `claim`      — anyone (typically the payee) posts a bond and a
///      commitment to a proof package asserting the BTC payment happened. The
///      full package is emitted in the event for off-chain watchers; only its
///      hash is stored. The claim is NOT verified here — that is the optimism.
///   3a. `challenge*`— within the window, anyone re-submits the package bytes
///      and points at ONE concrete inconsistency. If proven, the claim is
///      defeated, the bond is paid to the challenger, and the order reopens.
///   3b. `finalize`  — if the window passes unchallenged, the asset is released
///      to the beneficiary and the bond returned to the claimer.
///   4. `refundExpired` — if no valid claim is ever finalized and the order
///      expires, the solver reclaims the asset.
///
/// v1 is trust-minimized, NOT trustless: it relies on an honest checkpoint, L2
/// liveness (so a challenge can land within the window), and at least one
/// honest challenger. See the project README.
contract Settler {
    using BtcProofLib for bytes;

    enum Status {
        None,
        Open,
        Claimed,
        Finalized,
        Refunded
    }

    struct Order {
        address solver;
        address beneficiary;
        uint256 amountLocked;
        bytes32 checkpointId;
        bytes32 scriptHash; // keccak256 of the unique scriptPubKey
        uint64 minAmountSats;
        uint32 requiredConfs;
        uint256 requiredBond;
        uint64 expiry;
        Status status;
        // claim state (zeroed unless status == Claimed)
        address claimer;
        uint256 bond;
        bytes32 commitment;
        uint64 challengeDeadline;
    }

    CheckpointRegistry public immutable registry;
    /// @notice Seconds a claim must survive challenges before it can finalize.
    uint64 public immutable challengeWindow;

    // Network difficulty parameters (mirror of the Rust `Params`), used by the
    // retarget-aware difficulty challenge. For regtest: noRetargeting = true.
    bool public immutable noRetargeting;
    uint256 public immutable powLimit;
    uint64 public immutable powTargetTimespan;
    uint32 public immutable retargetInterval;

    uint256 public nextOrderId;
    mapping(uint256 => Order) public orders;
    /// @notice Enforces "unique address per order": a scriptPubKey can anchor
    ///         at most one order, so any payment maps to exactly one order and
    ///         every dispute is a positive inconsistency, never a proof of
    ///         absence.
    mapping(bytes32 => bool) public scriptUsed;

    event OrderOpened(
        uint256 indexed orderId,
        address indexed solver,
        address indexed beneficiary,
        uint256 amount,
        bytes32 checkpointId,
        bytes scriptPubKey,
        uint64 minAmountSats,
        uint32 requiredConfs,
        uint64 expiry,
        uint256 requiredBond
    );
    event ClaimSubmitted(
        uint256 indexed orderId, address indexed claimer, bytes32 commitment, bytes package
    );
    event ClaimDefeated(
        uint256 indexed orderId, address indexed challenger, uint8 fraudType, uint256 bond
    );
    event OrderFinalized(uint256 indexed orderId, address indexed beneficiary, uint256 amount);
    event OrderRefunded(uint256 indexed orderId, address indexed solver, uint256 amount);

    error BadStatus(Status have, Status want);
    error ScriptAlreadyUsed();
    error EmptyScript();
    error ZeroAmount();
    error WrongBond(uint256 have, uint256 want);
    error NotExpired();
    error WindowNotElapsed();
    error WindowElapsed();
    error NoFraudProven();
    error ScriptMismatch();
    error TransferFailed();

    constructor(
        CheckpointRegistry registry_,
        uint64 challengeWindow_,
        bool noRetargeting_,
        uint256 powLimit_,
        uint64 powTargetTimespan_,
        uint32 retargetInterval_
    ) {
        registry = registry_;
        challengeWindow = challengeWindow_;
        noRetargeting = noRetargeting_;
        powLimit = powLimit_;
        powTargetTimespan = powTargetTimespan_;
        retargetInterval = retargetInterval_;
    }

    /// @notice Current lifecycle status of an order.
    function statusOf(uint256 orderId) external view returns (Status) {
        return orders[orderId].status;
    }

    // --------------------------------------------------------------------- //
    //  1. Open                                                               //
    // --------------------------------------------------------------------- //

    function openOrder(
        address beneficiary,
        bytes32 checkpointId,
        bytes calldata scriptPubKey,
        uint64 minAmountSats,
        uint32 requiredConfs,
        uint64 expiry,
        uint256 requiredBond
    ) external payable returns (uint256 orderId) {
        if (msg.value == 0) revert ZeroAmount();
        if (scriptPubKey.length == 0) revert EmptyScript();
        // Reverts if the checkpoint is unknown — orders must anchor to a real one.
        registry.get(checkpointId);

        bytes32 scriptHash = keccak256(scriptPubKey);
        if (scriptUsed[scriptHash]) revert ScriptAlreadyUsed();
        scriptUsed[scriptHash] = true;

        orderId = nextOrderId++;
        orders[orderId] = Order({
            solver: msg.sender,
            beneficiary: beneficiary,
            amountLocked: msg.value,
            checkpointId: checkpointId,
            scriptHash: scriptHash,
            minAmountSats: minAmountSats,
            requiredConfs: requiredConfs,
            requiredBond: requiredBond,
            expiry: expiry,
            status: Status.Open,
            claimer: address(0),
            bond: 0,
            commitment: bytes32(0),
            challengeDeadline: 0
        });

        emit OrderOpened(
            orderId,
            msg.sender,
            beneficiary,
            msg.value,
            checkpointId,
            scriptPubKey,
            minAmountSats,
            requiredConfs,
            expiry,
            requiredBond
        );
    }

    // --------------------------------------------------------------------- //
    //  2. Claim (optimistic — not verified here)                            //
    // --------------------------------------------------------------------- //

    function claim(uint256 orderId, bytes calldata package) external payable {
        Order storage o = orders[orderId];
        if (o.status != Status.Open) revert BadStatus(o.status, Status.Open);
        if (msg.value != o.requiredBond) revert WrongBond(msg.value, o.requiredBond);

        // Optimism is about Bitcoin *validity*, not structural well-formedness:
        // reject a package that cannot even be parsed, so no un-challengeable
        // (locate-reverting) claim can ever reach finalize.
        package.locate();

        o.status = Status.Claimed;
        o.claimer = msg.sender;
        o.bond = msg.value;
        o.commitment = keccak256(package);
        o.challengeDeadline = uint64(block.timestamp) + challengeWindow;

        emit ClaimSubmitted(orderId, msg.sender, o.commitment, package);
    }

    // --------------------------------------------------------------------- //
    //  3a. Challenge — each entrypoint proves exactly one fraud              //
    // --------------------------------------------------------------------- //

    function challengePow(uint256 orderId, bytes calldata package, uint256 headerIndex) external {
        _requireChallengeable(orderId, package);
        if (!package.powFraud(headerIndex)) revert NoFraudProven();
        _defeatClaim(orderId, 0);
    }

    function challengeLinkage(uint256 orderId, bytes calldata package, uint256 headerIndex)
        external
    {
        Order storage o = _requireChallengeable(orderId, package);
        bytes32 anchor = registry.get(o.checkpointId).blockHash;
        if (!package.linkageFraud(headerIndex, anchor)) revert NoFraudProven();
        _defeatClaim(orderId, 1);
    }

    /// @notice Defeat a claim whose header `headerIndex` carries the wrong
    ///         difficulty. Computes the expected `nBits` with the full retarget
    ///         rule (constant within a period, recomputed on a 2016-block
    ///         boundary), so this holds across mainnet difficulty changes.
    function challengeBits(uint256 orderId, bytes calldata package, uint256 headerIndex) external {
        Order storage o = _requireChallengeable(orderId, package);
        CheckpointRegistry.Checkpoint memory cp = registry.get(o.checkpointId);
        BtcProofLib.ChainCtx memory ctx =
            BtcProofLib.ChainCtx(cp.height, cp.bits, cp.time, cp.epochStartTime);
        BtcProofLib.RetargetParams memory p =
            BtcProofLib.RetargetParams(noRetargeting, powLimit, powTargetTimespan, retargetInterval);
        if (!package.bitsFraud(headerIndex, ctx, p)) revert NoFraudProven();
        _defeatClaim(orderId, 2);
    }

    function challengeTimestamp(uint256 orderId, bytes calldata package, uint256 headerIndex)
        external
    {
        Order storage o = _requireChallengeable(orderId, package);
        uint32[11] memory recents = registry.get(o.checkpointId).recentTimestamps;
        if (!package.timestampFraud(headerIndex, recents)) revert NoFraudProven();
        _defeatClaim(orderId, 6);
    }

    function challengeConfirmations(uint256 orderId, bytes calldata package) external {
        Order storage o = _requireChallengeable(orderId, package);
        if (!package.confirmationsFraud(o.requiredConfs)) revert NoFraudProven();
        _defeatClaim(orderId, 3);
    }

    function challengeMerkle(uint256 orderId, bytes calldata package) external {
        _requireChallengeable(orderId, package);
        if (!package.merkleFraud()) revert NoFraudProven();
        _defeatClaim(orderId, 4);
    }

    function challengePayment(uint256 orderId, bytes calldata package, bytes calldata scriptPubKey)
        external
    {
        Order storage o = _requireChallengeable(orderId, package);
        if (keccak256(scriptPubKey) != o.scriptHash) revert ScriptMismatch();
        if (!package.paymentFraud(scriptPubKey, o.minAmountSats)) revert NoFraudProven();
        _defeatClaim(orderId, 5);
    }

    // --------------------------------------------------------------------- //
    //  3b/4. Finalize and refund                                            //
    // --------------------------------------------------------------------- //

    function finalize(uint256 orderId) external {
        Order storage o = orders[orderId];
        if (o.status != Status.Claimed) revert BadStatus(o.status, Status.Claimed);
        if (block.timestamp <= o.challengeDeadline) revert WindowNotElapsed();

        o.status = Status.Finalized;
        uint256 amount = o.amountLocked;
        uint256 bond = o.bond;
        address beneficiary = o.beneficiary;
        address claimer = o.claimer;

        emit OrderFinalized(orderId, beneficiary, amount);
        // Asset to the beneficiary; bond back to the honest claimer.
        _send(beneficiary, amount);
        _send(claimer, bond);
    }

    function refundExpired(uint256 orderId) external {
        Order storage o = orders[orderId];
        if (o.status != Status.Open) revert BadStatus(o.status, Status.Open);
        if (block.timestamp < o.expiry) revert NotExpired();

        o.status = Status.Refunded;
        uint256 amount = o.amountLocked;
        address solver = o.solver;

        emit OrderRefunded(orderId, solver, amount);
        _send(solver, amount);
    }

    // --------------------------------------------------------------------- //
    //  Internals                                                             //
    // --------------------------------------------------------------------- //

    function _requireChallengeable(uint256 orderId, bytes calldata package)
        internal
        view
        returns (Order storage o)
    {
        o = orders[orderId];
        if (o.status != Status.Claimed) revert BadStatus(o.status, Status.Claimed);
        if (block.timestamp > o.challengeDeadline) revert WindowElapsed();
        // The challenger must present the very bytes the claim committed to.
        if (keccak256(package) != o.commitment) revert NoFraudProven();
    }

    function _defeatClaim(uint256 orderId, uint8 fraudType) internal {
        Order storage o = orders[orderId];
        uint256 bond = o.bond;
        address challenger = msg.sender;

        // Reopen the order; the asset stays locked for an honest re-claim or a
        // post-expiry refund. The fraudulent claimer forfeits the bond.
        o.status = Status.Open;
        o.claimer = address(0);
        o.bond = 0;
        o.commitment = bytes32(0);
        o.challengeDeadline = 0;

        emit ClaimDefeated(orderId, challenger, fraudType, bond);
        _send(challenger, bond);
    }

    function _send(address to, uint256 amount) internal {
        if (amount == 0) return;
        (bool ok,) = payable(to).call{value: amount}("");
        if (!ok) revert TransferFailed();
    }
}
