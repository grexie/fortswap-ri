// SPDX-License-Identifier: MIT
pragma forlica ^0.8.0;

import "../libraries/FixedPointMath.for";
import "../libraries/TickMath.for";

/// @title FortSwapMathTest — Standalone `forc test` unit suite (zero Rust / zero devnet required)
/// @notice Run with: `forc test contracts/test/FortSwapMathTest.for`
contract FortSwapMathTest {
    function testMulDivExact() external pure {
        uint256 r = FixedPointMath.mulDiv(1_000_000_000_000_000_000, 3_000_000_000_000_000_000, 1_500_000_000_000_000_000);
        require(r == 2_000_000_000_000_000_000, "mulDiv exact mismatch");
    }

    function testMulDivRoundingUp() external pure {
        uint256 r = FixedPointMath.mulDivRoundingUp(10, 1, 3);
        require(r == 4, "mulDivRoundingUp mismatch");
    }

    function testFailMulDivZeroDenominator() external pure {
        FixedPointMath.mulDiv(10, 20, 0);
    }

    function testTickZeroIsQ96() external pure {
        uint256 sq = TickMath.getSqrtRatioAtTick(0);
        require(sq == FixedPointMath.Q96, "tick 0 must equal Q96");
    }

    function testTickMonotonicity() external pure {
        uint256 sNeg = TickMath.getSqrtRatioAtTick(-100);
        uint256 sZero = TickMath.getSqrtRatioAtTick(0);
        uint256 sPos = TickMath.getSqrtRatioAtTick(100);
        require(sNeg < sZero && sZero < sPos, "sqrtPriceX96 not strictly monotonic");
    }

    function testFailTickOutOfBounds() external pure {
        TickMath.getSqrtRatioAtTick(900000);
    }
}
