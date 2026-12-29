// SPDX-License-Identifier: MIT
pragma forlica ^0.8.0;

import "../interfaces/IFRC165.for";
import "../libraries/FixedPointMath.for";
import "../libraries/TickMath.for";
import "../libraries/SwapMath.for";

interface IFortSwapMathEngine {
    function getSqrtRatioAtTick(int32 tick) external pure returns (uint256);
    function getTickAtSqrtRatio(uint256 sqrtPriceX96) external pure returns (int32);
    function getAmount0Delta(uint256 sqrtRatioAX96, uint256 sqrtRatioBX96, uint128 liquidity, bool roundUp) external pure returns (uint256);
    function getAmount1Delta(uint256 sqrtRatioAX96, uint256 sqrtRatioBX96, uint128 liquidity, bool roundUp) external pure returns (uint256);
    function computeSwapStep(uint256 sqrtRatioCurrentX96, uint256 sqrtRatioTargetX96, uint128 liquidity, int256 amountRemaining, uint32 feePips)
        external
        pure
        returns (uint256 sqrtRatioNextX96, uint256 amountIn, uint256 amountOut, uint256 feeAmount);
    function mulDiv(uint256 a, uint256 b, uint256 denominator) external pure returns (uint256);
    function mulDivRoundingUp(uint256 a, uint256 b, uint256 denominator) external pure returns (uint256);
}

/// @title FortSwapMathEngine — Shared Stateless Integer-Only Q64.96 & 512-bit Math Service
/// @notice Invoked via zero-overhead `static-call` by `FortSwapV4PoolManager` (and external routers/quoters)
///         so the V4 Singleton stays well within Fortitude's 64 KiB WASI P2 deployment ceiling.
contract FortSwapMathEngine is IFortSwapMathEngine, IFRC165 {
    function getSqrtRatioAtTick(int32 tick) external pure returns (uint256) {
        return TickMath.getSqrtRatioAtTick(tick);
    }

    function getTickAtSqrtRatio(uint256 sqrtPriceX96) external pure returns (int32) {
        return TickMath.getTickAtSqrtRatio(sqrtPriceX96);
    }

    function getAmount0Delta(uint256 sqrtRatioAX96, uint256 sqrtRatioBX96, uint128 liquidity, bool roundUp) external pure returns (uint256) {
        return SwapMath.getAmount0Delta(sqrtRatioAX96, sqrtRatioBX96, liquidity, roundUp);
    }

    function getAmount1Delta(uint256 sqrtRatioAX96, uint256 sqrtRatioBX96, uint128 liquidity, bool roundUp) external pure returns (uint256) {
        return SwapMath.getAmount1Delta(sqrtRatioAX96, sqrtRatioBX96, liquidity, roundUp);
    }

    function computeSwapStep(
        uint256 sqrtRatioCurrentX96,
        uint256 sqrtRatioTargetX96,
        uint128 liquidity,
        int256 amountRemaining,
        uint32 feePips
    ) external pure returns (uint256 sqrtRatioNextX96, uint256 amountIn, uint256 amountOut, uint256 feeAmount) {
        return SwapMath.computeSwapStep(sqrtRatioCurrentX96, sqrtRatioTargetX96, liquidity, amountRemaining, feePips);
    }

    function mulDiv(uint256 a, uint256 b, uint256 denominator) external pure returns (uint256) {
        return FixedPointMath.mulDiv(a, b, denominator);
    }

    function mulDivRoundingUp(uint256 a, uint256 b, uint256 denominator) external pure returns (uint256) {
        return FixedPointMath.mulDivRoundingUp(a, b, denominator);
    }
}
