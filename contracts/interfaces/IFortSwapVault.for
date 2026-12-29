// SPDX-License-Identifier: MIT
pragma forlica ^0.8.0;

/// @title IFortSwapVault — Unified FIP-114 Level 2 Shielded Multi-Asset Settlement & ERC-6909 Vault
/// @notice Supports ANY FRC-20 (including WFORT for native FORT) and FRC-34 (Escrow-enabled or Legacy FRC-4634).
interface IFortSwapVault {
    function domainSeparator() external view returns (bytes32);
    function assetKind(tag32 asset) external view returns (uint8);
    function poolBalance(tag32 pool, tag32 asset) external view returns (uint128);
    function merkleRoot() external view returns (bytes32);
    function nextLeafIndex() external view returns (uint64);
    function isValidRoot(bytes32 root) external view returns (bool);
    function isNullified(bytes32 nullifier) external view returns (bool);

    /// @notice Pool pulls `amount` of `asset` from its credited vault reserve to a target pool or contract.
    function poolTransferCredit(tag32 asset, tag32 toPool, uint128 amount) external returns (bool);

    /// @notice Pool disburses `amount` of `asset` from its credited vault reserve into a fresh
    ///         unlinkable shielded claim commitment inside the Vault (zero wallet address exposure, exact amountOut).
    function poolEmitShieldedClaim(tag32 asset, bytes32 claimCommitment, uint128 amount) external returns (bool);

    /// @notice Pool disburses `amount` of `asset` directly to an FRC-20 tag or an opted-in FRC-34Escrow receiver contract.
    function poolDisburseDirect(tag32 asset, tag32 recipient, uint128 amount) external returns (bool);

    /// @notice Pool disburses `amount` of `asset` directly into a token-level FRC-34 escrow claim (shorter exit,
    ///         no intermediate vault note; for FRC-20 treats `tokenClaimCommitment` as the direct `tag32` recipient).
    function poolDisburseToClaim(tag32 asset, bytes32 tokenClaimCommitment, uint128 amount) external returns (bool);

    /// @notice Direct non-shielded deposit of contract-owned FRC-20 (including WFORT) into a target pool's vault balance.
    function depositDirectToPool(tag32 pool, tag32 asset, uint128 amount) external returns (bool);

    /// @notice Depositor-bound direct pool funding from an FRC-34Escrow receipt (prevents escrow front-running).
    function depositDirectToPoolFRC34Escrow(tag32 pool, tag32 asset, uint128 amount, bytes32 depositNonce) external returns (bool);

    /// @notice Atomic push-deposit receiver for `IFRC20Push.transferAndCall` (solves per-contract scoped wallet tags).
    function onFRC20Received(tag32 from, uint256 amount, bytes memory data) external returns (bytes4);
}
