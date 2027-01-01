// SPDX-License-Identifier: MIT
pragma forlica ^0.9.0;

/// @title IFRC2634ScopedPermit — Atomic Cross-Contract Scoped Spending Authorization for FRC-20 (0x3d5937a6)
/// @notice Extension to FRC-2634 (FIP-114 Level 2) allowing a wallet or relayer to execute a
///         single top-level atomic transaction (`consumeScopedPermitAndCall`, `0xc6d5e2bd`) on the FRC-20 token
///         that verifies the FIP-114 L2 STARK permit proof (up to 262 KiB), nullifies `permitNf`,
///         transfers `amount <= maxAmount` from the owner's token-scoped tag to `spender`, and
///         atomically invokes `IFRC20Receiver(spender).onFRC20Received(bytes40(owner), amount, callbackData)`
///         with `callbackData` cryptographically bound via `operationHash == crypto.poseidon2(callbackData)`.
///
///         Zero separate `approve()` step, zero shared caller identity across contracts, and
///         100% compatible with Protocol V14's 64 KiB cross-contract subcall payload cap.
///
///         Note: FRC-20 balances remain public by design; this interface fixes cross-contract
///         authorization interoperability without weakening per-contract caller tags. Use FRC-34
///         for shielded note-in / note-out unlinkability.
interface IFRC2634ScopedPermit {
    event ScopedPermitConsumed(
        bytes32 indexed permitNf,
        bytes32 indexed tokenOwnerTag,
        address indexed spender,
        uint128 amount,
        bytes32 operationHash
    );

    function domainSeparator() external view returns (bytes32);
    function genesisHash() external view returns (bytes32);
    function isPermitNullified(bytes32 permitNf) external view returns (bool);

    function consumeScopedPermitAndCall(
        bytes32 tokenOwnerTag,
        address spender,
        bytes32 spenderHash,
        bytes32 operationHash,
        bytes32 genesisDigest,
        bytes32 assetHash,
        bytes32 domainSep,
        bytes32 permitDigest,
        bytes32 permitNf,
        uint128 maxAmount,
        uint128 amount,
        uint64 expiryMs,
        bytes memory callbackData,
        bytes memory zkProof
    ) external returns (bool);
}
