// SPDX-License-Identifier: MIT
pragma forlica ^0.9.0;

/// @title IFortSwapVault — Unified FIP-114 Level 2 Shielded Multi-Asset Settlement & ERC-6909 Vault
/// @notice Supports ANY FRC-20 (including WFORT for native FORT) and permissionless `IFRC34Escrow` FRC-34 tokens.
interface IFortSwapVault {
    function genesisHash() external view returns (bytes32);
    function domainSeparator() external view returns (bytes32);
    function assetKind(address asset) external view returns (uint8);
    function poolBalance(address pool, address asset) external view returns (uint128);
    function boundFundingKey(address pool, address asset, bytes32 intentHash) external pure returns (bytes32);
    function boundPoolFunding(address pool, address asset, bytes32 intentHash) external view returns (uint128);
    function claimAmount(address fromPool, address asset, bytes32 claimCommitment) external view returns (uint128);
    function claimAsset(address fromPool, address asset, bytes32 claimCommitment) external view returns (address);
    function merkleRoot() external view returns (bytes32);
    function nextLeafIndex() external view returns (uint64);
    function isValidRoot(bytes32 root) external view returns (bool);
    function isNullified(bytes32 nullifier) external view returns (bool);

    /// @notice Target pool/router consumes exact `requiredAmount` from intent-bound funding and automatically
    ///         refunds any `(funded - requiredAmount)` surplus into the depositor's pre-bound Vault claim.
    ///         Pass `requiredAmount == type(uint128).max` to consume 100% of bound funding (returns consumed amount).
    function consumeBoundFunding(address asset, bytes32 intentHash, uint128 requiredAmount) external returns (uint128);

    /// @notice Permissionlessly refunds expired unconsumed bound funding into the depositor's pre-bound Vault claim.
    function refundExpiredBoundFunding(address target, address asset, bytes32 intentHash) external returns (uint128 refunded);

    /// @notice Pool pulls `amount` of `asset` from its credited vault reserve to a target pool or contract.
    function poolTransferCredit(address asset, address toPool, uint128 amount) external returns (bool);

    /// @notice Pool disburses `amount` of `asset` from its credited vault reserve into a fresh
    ///         unlinkable shielded claim commitment scoped to `(address(msg.sender), claimCommitment)`.
    function poolEmitShieldedClaim(address asset, bytes32 claimCommitment, uint128 amount) external returns (bool);

    /// @notice Pool disburses `amount` of `asset` directly to an FRC-20 `tag40` (passed as `bytes40` and verified
    ///         on-chain by `asset`) or an opted-in `IFRC34EscrowReceiver` contract.
    function poolDisburseDirect(address asset, bytes40 recipient, uint128 amount) external returns (bool);

    /// @notice Pool disburses `amount` of `asset` directly into a token-level FRC-34 escrow claim (shorter exit,
    ///         no intermediate vault note; for FRC-20 derives `tag40.forContract(tokenClaimCommitment, asset)`).
    function poolDisburseToClaim(address asset, bytes32 tokenClaimCommitment, uint128 amount) external returns (bool);

    /// @notice Direct non-shielded deposit of contract-owned FRC-20 (including WFORT) into the caller's own vault credit (`pool == address(msg.sender)`).
    function depositDirectToPool(address pool, address asset, uint128 amount) external returns (bool);

    /// @notice Depositor-bound direct pool funding from an FRC-34Escrow receipt (prevents escrow front-running).
    function depositDirectToPoolFRC34Escrow(address pool, address asset, uint128 amount, bytes32 depositNonce) external returns (bool);

    /// @notice Intent-bound direct pool funding from an FRC-34Escrow receipt (prevents Tx 1 -> Tx 2 MEV theft).
    function depositDirectToPoolFRC34EscrowBound(
        address pool,
        address asset,
        uint128 amount,
        bytes32 depositNonce,
        bytes32 intentHash,
        bytes32 refundClaim,
        uint64 refundAfterMs
    ) external returns (bool);

    /// @notice Atomic push-deposit receiver for `IFRC20Push.transferAndCall` / `consumeScopedPermitAndCall`
    ///         requiring the 104-byte intent-bound funding envelope (legacy unbound pool pushes are rejected).
    function onFRC20Received(bytes40 from, uint256 amount, bytes memory data) external returns (bytes4);
}
