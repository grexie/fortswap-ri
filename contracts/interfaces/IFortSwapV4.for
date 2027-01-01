// SPDX-License-Identifier: MIT
pragma forlica ^0.9.0;

/// @title IUnlockCallback — Uniswap V4 Flash Accounting Unlock Callback
interface IUnlockCallback {
    function unlockCallback(bytes memory data) external returns (bytes memory);
}

/// @title IHooks — Uniswap V4 Pool Lifecycle Hooks (with Dynamic LP Fee Override)
interface IHooks {
    /// @notice Bitmask of active hook callbacks:
    ///   bit 0: beforeInitialize, bit 1: afterInitialize,
    ///   bit 2: beforeAddLiquidity, bit 3: afterAddLiquidity,
    ///   bit 4: beforeRemoveLiquidity, bit 5: afterRemoveLiquidity,
    ///   bit 6: beforeSwap, bit 7: afterSwap,
    ///   bit 8: beforeDonate, bit 9: afterDonate
    function getHookPermissions() external view returns (uint16);

    function beforeInitialize(bytes40 sender, bytes32 poolId, uint256 sqrtPriceX96) external returns (bytes4);
    function afterInitialize(bytes40 sender, bytes32 poolId, uint256 sqrtPriceX96, int32 tick) external returns (bytes4);
    function beforeAddLiquidity(bytes40 sender, bytes32 poolId, int32 tickLower, int32 tickUpper, int128 liquidityDelta, bytes memory hookData) external returns (bytes4);
    function afterAddLiquidity(bytes40 sender, bytes32 poolId, int32 tickLower, int32 tickUpper, int128 liquidityDelta, int256 delta0, int256 delta1, bytes memory hookData) external returns (bytes4);
    function beforeRemoveLiquidity(bytes40 sender, bytes32 poolId, int32 tickLower, int32 tickUpper, int128 liquidityDelta, bytes memory hookData) external returns (bytes4);
    function afterRemoveLiquidity(bytes40 sender, bytes32 poolId, int32 tickLower, int32 tickUpper, int128 liquidityDelta, int256 delta0, int256 delta1, bytes memory hookData) external returns (bytes4);
    /// @notice Returns (selector, lpFeeOverride). Set bit 22 (`0x400000`, `OVERRIDE_FEE_FLAG`) on lpFeeOverride
    ///         to override the pool's swap fee (in millionths / pips, strictly `< 1_000_000`) for this swap.
    function beforeSwap(bytes40 sender, bytes32 poolId, bool zeroForOne, int256 amountSpecified, uint256 sqrtPriceLimitX96, bytes memory hookData) external returns (bytes4, uint32);
    function afterSwap(bytes40 sender, bytes32 poolId, bool zeroForOne, int256 amountSpecified, int256 delta0, int256 delta1, bytes memory hookData) external returns (bytes4);
    function beforeDonate(bytes40 sender, bytes32 poolId, uint256 amount0, uint256 amount1, bytes memory hookData) external returns (bytes4);
    function afterDonate(bytes40 sender, bytes32 poolId, uint256 amount0, uint256 amount1, bytes memory hookData) external returns (bytes4);
}

/// @title IFortSwapV4PoolManager — Shielded Uniswap V4 Singleton PoolManager Interface
interface IFortSwapV4PoolManager {
    function vault() external view returns (address);
    function computePoolId(address currency0, address currency1, uint32 fee, int32 tickSpacing, address hooks) external pure returns (bytes32);
    function getSlot0(bytes32 poolId) external view returns (uint256 sqrtPriceX96, int32 tick, uint32 protocolFee, uint32 lpFee);
    function getLiquidity(bytes32 poolId) external view returns (uint128);
    function getPoolCurrencies(bytes32 poolId) external view returns (address currency0, address currency1, address hooks);
    function currencyDelta(address currency) external view returns (int256);
    function currencyDeltaOf(tag40 owner, address currency) external view returns (int256);
    function claimBalance(tag40 owner, address currency) external view returns (uint256);

    function initialize(address currency0, address currency1, uint32 fee, int32 tickSpacing, address hooks, uint256 sqrtPriceX96) external returns (bytes32 poolId, int32 tick);
    function unlock(bytes memory data) external returns (bytes memory);
    function modifyLiquidity(bytes32 poolId, bytes32 positionSalt, int32 tickLower, int32 tickUpper, int128 liquidityDelta, bytes memory hookData) external returns (int256 delta0, int256 delta1);
    function swap(bytes32 poolId, bool zeroForOne, int256 amountSpecified, uint256 sqrtPriceLimitX96, bytes memory hookData) external returns (int256 delta0, int256 delta1);
    function donate(bytes32 poolId, uint256 amount0, uint256 amount1, bytes memory hookData) external returns (int256 delta0, int256 delta1);
    function sync(address currency) external;
    function settle(address currency) external returns (uint256 paid);
    function take(address currency, bytes40 to, uint256 amount) external;
    function takeToShieldedClaim(address currency, bytes32 claimCommitment, uint256 amount) external;
    function takeToTokenClaim(address currency, bytes32 toOrClaim, uint256 amount) external;
    function mintClaim(tag40 to, address currency, uint256 amount) external;
    function burnClaim(tag40 from, address currency, uint256 amount) external;
}
