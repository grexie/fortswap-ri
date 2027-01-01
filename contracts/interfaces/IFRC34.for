// SPDX-License-Identifier: MIT
pragma forlica ^0.8.0;

/// @title FRC-34 Fully Shielded-Map Fungible Token Standard (FIP-114 Level 2, Interface ID 0x8aca7b37)
interface IFRC34 {
    event ShieldedMint(bytes32 indexed mintNf, bytes32 outCm0, bytes32 outCm1, uint128 amount, bytes32 auxHash, bytes encryptedNotes);
    event ShieldedTransfer(bytes32 indexed nf0, bytes32 indexed nf1, bytes32 outCm0, bytes32 outCm1, bytes32 auxHash, bytes encryptedNotes);
    event ShieldedBurn(bytes32 indexed nf0, bytes32 indexed nf1, bytes32 changeCm, uint128 burnAmount, bytes32 auxHash, bytes encryptedNotes);
    event ShieldedMapCreated(bytes32 indexed initNf, bytes32 indexed newCm, bytes32 auxHash, bytes encryptedEntry);
    event ShieldedMapUpdated(bytes32 indexed prevNf, bytes32 indexed newCm, bytes32 auxHash, bytes encryptedEntry);

    function name() external view returns (string memory);
    function symbol() external view returns (string memory);
    function decimals() external view returns (uint8);
    function iconUrl() external view returns (string memory);
    function domainSeparator() external view returns (bytes32);
    function totalSupply() external view returns (uint128);
    function maxSupply() external view returns (uint128);
    function minterCommitment() external view returns (bytes32);
    function merkleRoot() external view returns (bytes32);
    function nextLeafIndex() external view returns (uint64);
    function isValidRoot(bytes32 root) external view returns (bool);
    function isNullified(bytes32 nullifier) external view returns (bool);
    function kvMerkleRoot() external view returns (bytes32);
    function kvNextLeafIndex() external view returns (uint64);
    function isValidKvRoot(bytes32 root) external view returns (bool);
    function isKvNullified(bytes32 nullifier) external view returns (bool);

    function shieldedMint(
        bytes32 domainSep,
        uint128 amount,
        bytes32 minterComm,
        bytes32 mintNf,
        bytes32 outCm0,
        bytes32 outCm1,
        bytes32 auxHash,
        bytes memory encryptedNotes,
        bytes memory zkProof
    ) external returns (bool);

    function shieldedTransfer(
        bytes32 domainSep,
        bytes32 anchorRoot,
        bytes32 nf0,
        bytes32 nf1,
        bytes32 outCm0,
        bytes32 outCm1,
        bytes32 auxHash,
        bytes memory encryptedNotes,
        bytes memory zkProof
    ) external returns (bool);

    function shieldedBurn(
        bytes32 domainSep,
        bytes32 anchorRoot,
        bytes32 nf0,
        bytes32 nf1,
        bytes32 changeCm,
        uint128 burnAmount,
        bytes32 auxHash,
        bytes memory encryptedNotes,
        bytes memory zkProof
    ) external returns (bool);

    function shieldedMapCreate(
        bytes32 domainSep,
        bytes32 initNf,
        bytes32 newCm,
        bytes32 auxHash,
        bytes memory encryptedEntry,
        bytes memory zkProof
    ) external returns (bool);

    function shieldedMapUpdate(
        bytes32 domainSep,
        bytes32 anchorRoot,
        bytes32 prevNf,
        bytes32 newCm,
        bytes32 auxHash,
        bytes memory encryptedEntry,
        bytes memory zkProof
    ) external returns (bool);
}

/// @title IFRC34Escrow — Permissionless Depositor-Bound Contract-Only Escrow Extension for FRC-34 AMM Composability
/// @notice Zero user wallet addresses ever enter this extension. Users prove note ownership in ZK to
///         lock escrow for a `targetContract` bound to a unique `depositCommitment` (preventing
///         front-running / surplus stealing between deposit and vault credit); ONLY the credited
///         contract (`address(msg.sender)` via `fort-vm` `call-contract`) may consume a deposit commitment,
///         transfer escrow credit to another contract, or open a shielded output claim.
interface IFRC34Escrow {
    function escrowBalance(address contractAddr) external view returns (uint128);
    function escrowDepositAmount(address contractAddr, bytes32 depositCommitment) external view returns (uint128);
    function consumeEscrowDeposit(bytes32 depositCommitment, uint128 amount) external returns (bool);
    function transferEscrow(address toContract, uint128 amount) external returns (bool);
    function openEscrowClaim(bytes32 claimCommitment, uint128 amount) external returns (bool);
    function escrowClaimAmount(address fromContract, bytes32 claimCommitment) external view returns (uint128);
}

/// @title IFRC34EscrowReceiver — Explicit Opt-In Hook for Contracts Receiving Direct FRC-34 Escrow
/// @notice Prevents `ShieldedAssetVault.poolDisburseDirect` from accidentally transferring FRC-34 escrow
///         to a user wallet tag (which has no contract code and cannot spend contract-only escrow).
interface IFRC34EscrowReceiver {
    function acceptsFRC34Escrow() external view returns (bool);
}
