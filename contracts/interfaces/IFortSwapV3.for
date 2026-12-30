// SPDX-License-Identifier: MIT
pragma forlica ^0.8.0;

interface IFortSwapV3Pool {
    function factory() external view returns (tag32);
    function vault() external view returns (tag32);
    function token0() external view returns (tag32);
    function token1() external view returns (tag32);
    function fee() external view returns (uint32);
    function tickSpacing() external view returns (int32);
    function maxLiquidityPerTick() external view returns (uint128);
    function slot0() external view returns (uint256 sqrtPriceX96, int32 tick, uint16 observationIndex, uint16 observationCardinality, uint8 feeProtocol, bool unlocked);
    function liquidity() external view returns (uint128);
    function feeGrowthGlobal0X128() external view returns (uint256);
    function feeGrowthGlobal1X128() external view returns (uint256);

    function initialize(uint256 sqrtPriceX96) external;
    function mint(bytes32 salt, int32 tickLower, int32 tickUpper, uint128 amount, uint64 deadlineMs) external returns (uint256 amount0, uint256 amount1);
    function burn(bytes32 salt, int32 tickLower, int32 tickUpper, uint128 amount, uint64 deadlineMs) external returns (uint256 amount0, uint256 amount1);
    function collect(tag32 recipient, bytes32 salt, int32 tickLower, int32 tickUpper, uint128 amount0Requested, uint128 amount1Requested, uint64 deadlineMs) external returns (uint128 amount0, uint128 amount1);
    function collectTo(tag32 recipient0, tag32 recipient1, bytes32 salt, int32 tickLower, int32 tickUpper, uint128 amount0Requested, uint128 amount1Requested, uint64 deadlineMs) external returns (uint128 amount0, uint128 amount1);
    function collectToShieldedClaim(bytes32 salt, int32 tickLower, int32 tickUpper, uint128 amount0Requested, uint128 amount1Requested, bytes32 claimCommitment0, bytes32 claimCommitment1, uint64 deadlineMs) external returns (uint128 amount0, uint128 amount1);
    function collectToTokenClaims(bytes32 salt, int32 tickLower, int32 tickUpper, uint128 amount0Requested, uint128 amount1Requested, bytes32 toOrClaim0, bytes32 toOrClaim1, uint64 deadlineMs) external returns (uint128 amount0, uint128 amount1);
    function swap(tag32 recipient, bool zeroForOne, int256 amountSpecified, uint256 sqrtPriceLimitX96, uint64 deadlineMs) external returns (int256 amount0, int256 amount1);
    function swapToShieldedClaim(bytes32 claimCommitment, bool zeroForOne, int256 amountSpecified, uint256 sqrtPriceLimitX96, uint64 deadlineMs) external returns (int256 amount0, int256 amount1);
    function swapToTokenClaim(bytes32 toOrClaim, bool zeroForOne, int256 amountSpecified, uint256 sqrtPriceLimitX96, uint64 deadlineMs) external returns (int256 amount0, int256 amount1);
}

interface IFortSwapV3Factory {
    function owner() external view returns (tag32);
    function vault() external view returns (tag32);
    function poolImplementation() external view returns (tag32);
    function feeAmountTickSpacing(uint32 fee) external view returns (int32);
    function getPool(tag32 tokenA, tag32 tokenB, uint32 fee) external view returns (tag32);
    function createPool(tag32 tokenA, tag32 tokenB, uint32 fee) external returns (tag32 pool);
}
