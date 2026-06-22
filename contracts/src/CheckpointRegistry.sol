// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// @title CheckpointRegistry
/// @notice The manual (v1) trusted anchor store. A checkpoint is a Bitcoin
///         block that the system treats as canonical; every proof package must
///         extend a registered checkpoint. The honesty of these values is one
///         of v1's explicit trust assumptions — it is replaced by a succinct
///         proof in v2, after which no manual checkpoint is needed.
contract CheckpointRegistry {
    struct Checkpoint {
        uint32 height;
        bytes32 blockHash; // internal byte order, as hashed
        uint32 bits; // compact target in force at this checkpoint
        uint32 time;
        uint32 epochStartTime; // first block of the difficulty epoch (for retarget; see Settler)
        uint32[11] recentTimestamps; // oldest-first, ending at `height`; feeds median-time-past
        bool exists;
    }

    address public owner;
    mapping(bytes32 => Checkpoint) private _checkpoints;

    event OwnerChanged(address indexed from, address indexed to);
    event CheckpointSet(bytes32 indexed id, uint32 height, bytes32 blockHash, uint32 bits);

    error NotOwner();
    error UnknownCheckpoint(bytes32 id);

    modifier onlyOwner() {
        if (msg.sender != owner) revert NotOwner();
        _;
    }

    constructor(address owner_) {
        owner = owner_;
        emit OwnerChanged(address(0), owner_);
    }

    function transferOwnership(address to) external onlyOwner {
        emit OwnerChanged(owner, to);
        owner = to;
    }

    /// @notice Register or update a checkpoint under `id`.
    function setCheckpoint(
        bytes32 id,
        uint32 height,
        bytes32 blockHash,
        uint32 bits,
        uint32 time,
        uint32 epochStartTime,
        uint32[11] calldata recentTimestamps
    ) external onlyOwner {
        _checkpoints[id] = Checkpoint({
            height: height,
            blockHash: blockHash,
            bits: bits,
            time: time,
            epochStartTime: epochStartTime,
            recentTimestamps: recentTimestamps,
            exists: true
        });
        emit CheckpointSet(id, height, blockHash, bits);
    }

    function get(bytes32 id) external view returns (Checkpoint memory cp) {
        cp = _checkpoints[id];
        if (!cp.exists) revert UnknownCheckpoint(id);
    }
}
