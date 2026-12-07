// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract AuditCheckpointRegistry {
    address public immutable owner;

    struct Checkpoint {
        bytes32 checkpointHash;
        uint256 timestamp;
        bool exists;
    }

    mapping(uint256 => Checkpoint) private checkpoints;

    event CheckpointAnchored(
        uint256 indexed sequence,
        bytes32 checkpointHash,
        uint256 timestamp
    );

    modifier onlyOwner() {
        require(msg.sender == owner, "Not authorized");
        _;
    }

    constructor() {
        owner = msg.sender;
    }

    function anchorCheckpoint(
        uint256 sequence,
        bytes32 checkpointHash
    ) external onlyOwner {
        require(checkpointHash != bytes32(0), "Invalid checkpoint hash");
        require(!checkpoints[sequence].exists, "Checkpoint already exists");

        checkpoints[sequence] = Checkpoint({
            checkpointHash: checkpointHash,
            timestamp: block.timestamp,
            exists: true
        });

        emit CheckpointAnchored(
            sequence,
            checkpointHash,
            block.timestamp
        );
    }

    function getCheckpoint(
        uint256 sequence
    )
        external
        view
        returns (
            bytes32 checkpointHash,
            uint256 timestamp,
            bool exists
        )
    {
        Checkpoint memory checkpoint = checkpoints[sequence];

        return (
            checkpoint.checkpointHash,
            checkpoint.timestamp,
            checkpoint.exists
        );
    }
}
