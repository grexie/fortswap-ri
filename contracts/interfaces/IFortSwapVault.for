// SPDX-License-Identifier: MIT
pragma forlica ^0.8.0;

/// @title IFortSwapVault — Unified FIP-114 Level 2 Shielded Multi-Asset Settlement & ERC-6909 Vault
/// @notice Supports ANY FRC-20 (including WFORT for native FORT) and permissionless `IFRC34Escrow` FRC-34 tokens.
interface IFortSwapVault {
    function genesisHash() external view returns (bytes32);
    function domainSeparator() external view returns (bytes32);
    function assetKind(tag32 asset) external view returns (uint8);
    function poolBalance(tag32 pool, tag32 asset) external view returns (uint128);
    function boundFundingKey(tag32 pool, tag32 asset, bytes32 intentHash) external pure returns (bytes32);
    function boundPoolFunding(tag32 pool, tag32 asset, bytes32 intentHash) external view returns (uint128);
    function claimAmount(tag32 fromPool, tag32 asset, bytes32 claimCommitment) external view returns (uint128);
    function claimAsset(tag32 fromPool, tag32 asset, bytes32 claimCommitment) external view returns (tag32);
    function merkleRoot() external view returns (bytes32);
    function nextLeafIndex() external view returns (uint64);
    function isValidRoot(bytes32 root) external view returns (bool);
    function isNullified(bytes32 nullifier) external view returns (bool);

    /// @notice Target pool/router consumes exact `requiredAmount` from intent-bound funding and automatically
    ///         refunds any `(funded - requiredAmount)` surplus into the depositor's pre-bound Vault claim.
    ///         Pass `requiredAmount == type(uint128).max` to consume 100% of bound funding (returns consumed amount).
    function consumeBoundFunding(tag32 asset, bytes32 intentHash, uint128 requiredAmount) external returns (uint128);

    /// @notice Permissionlessly refunds expired unconsumed bound funding into the depositor's pre-bound Vault claim.
    function refundExpiredBoundFunding(tag32 target, tag32 asset, bytes32 intentHash) external returns (uint128 refunded);

    /// @notice Pool pulls `amount` of `asset` from its credited vault reserve to a target pool or contract.
    function poolTransferCredit(tag32 asset, tag32 toPool, uint128 amount) external returns (bool);

    /// @notice Pool disburses `amount` of `asset` from its credited vault reserve into a fresh
    ///         unlinkable shielded claim commitment scoped to `(msg.sender, claimCommitment)`.
    function poolEmitShieldedClaim(tag32 asset, bytes32 claimCommitment, uint128 amount) external returns (bool);

    /// @notice Pool disburses `amount` of `asset` directly to an FRC-20 tag or an opted-in FRC-34Escrow receiver contract.
    function poolDisburseDirect(tag32 asset, tag32 recipient, uint128 amount) external returns (bool);

    /// @notice Pool disburses `amount` of `asset` directly into a token-level FRC-34 escrow claim (shorter exit,
    ///         no intermediate vault note; for FRC-20 treats `tokenClaimCommitment` as the direct `tag32` recipient).
    function poolDisburseToClaim(tag32 asset, bytes32 tokenClaimCommitment, uint128 amount) external returns (bool);

    /// @notice Direct non-shielded deposit of contract-owned FRC-20 (including WFORT) into the caller's own vault credit (`pool == msg.sender`).
    function depositDirectToPool(tag32 pool, tag32 asset, uint128 amount) external returns (bool);

    /// @notice Depositor-bound direct pool funding from an FRC-34Escrow receipt (prevents escrow front-running).
    function depositDirectToPoolFRC34Escrow(tag32 pool, tag32 asset, uint128 amount, bytes32 depositNonce) external returns (bool);

    /// @notice Intent-bound direct pool funding from an FRC-34Escrow receipt (prevents Tx 1 -> Tx 2 MEV theft).
    function depositDirectToPoolFRC34EscrowBound(
        tag32 pool,
        tag32 asset,
        uint128 amount,
        bytes32 depositNonce,
        bytes32 intentHash,
        bytes32 refundClaim,
        uint64 refundAfterMs
    ) external returns (bool);

    /// @notice Atomic push-deposit receiver for `IFRC20Push.transferAndCall` / `consumeScopedPermitAndCall`
    ///         requiring the 104-byte intent-bound funding envelope (legacy 32-byte unbound pool pushes are rejected).
    function onFRC20Received(tag32 from, uint256 amount, bytes memory data) external returns (bytes4);
}
