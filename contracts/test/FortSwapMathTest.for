// SPDX-License-Identifier: MIT
pragma forlica ^0.8.0;

import "../libraries/FixedPointMath.for";
import "../libraries/TickMath.for";
import "../libraries/SwapMath.for";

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

    /// Regression (`SWAP-007`): `addDelta` and `addDeltaSigned` must handle `type(int128).min` (`-2^127`) without overflow.
    function testAddDeltaInt128MinNoOverflow() external pure {
        uint128 pow127 = uint128(1) << 127;
        int128 i128Min = type(int128).min;
        require(FixedPointMath.addDelta(pow127, i128Min) == 0, "addDelta(2^127, i128.min) != 0");
        require(FixedPointMath.addDeltaSigned(pow127, i128Min, false) == 0, "addDeltaSigned false failed");
        require(FixedPointMath.addDeltaSigned(0, i128Min, true) == pow127, "addDeltaSigned negate i128.min failed");
        require(FixedPointMath.absInt128(i128Min) == pow127, "absInt128(i128.min) != 2^127");
    }

    /// Regression (`SWAP-010`): `SwapMath.computeSwapStep` must revert cleanly when `feePips == 1_000_000` (no div-by-zero).
    function testFailSwapMathRejectsMaxFeePips() external pure {
        uint256 q96 = FixedPointMath.Q96;
        uint256 target = TickMath.getSqrtRatioAtTick(-60);
        SwapMath.computeSwapStep(q96, target, 0, 1000, 1000000);
    }

    /// Regression (`Codex 6.3 SWAP-001`): verify all 4 canonical fee tiers in millionths/pips
    /// (`100` = 0.01%/1bp, `500` = 0.05%/5bps, `3000` = 0.30%/30bps, `10000` = 1.00%/100bps).
    function testFeeTiersMillionthsPipsExact() external pure {
        uint256 cur = FixedPointMath.Q96;
        uint256 tgt = TickMath.getSqrtRatioAtTick(-600);
        uint128 liq = 1_000_000_000_000;
        int256 amtIn = 1_000_000;

        (, , , uint256 f100) = SwapMath.computeSwapStep(cur, tgt, liq, amtIn, 100);
        (, , , uint256 f500) = SwapMath.computeSwapStep(cur, tgt, liq, amtIn, 500);
        (, , , uint256 f3000) = SwapMath.computeSwapStep(cur, tgt, liq, amtIn, 3000);
        (, , , uint256 f10000) = SwapMath.computeSwapStep(cur, tgt, liq, amtIn, 10000);

        // Exact input of 1_000_000 within range: fee = ceil(amtIn * feePips / 1_000_000) (+ rounding dust <= 2)
        require(f100 >= 100 && f100 <= 102, "100 pips (0.01% = 1 bp) fee mismatch");
        require(f500 >= 500 && f500 <= 502, "500 pips (0.05% = 5 bps) fee mismatch");
        require(f3000 >= 3000 && f3000 <= 3002, "3000 pips (0.30% = 30 bps) fee mismatch");
        require(f10000 >= 10000 && f10000 <= 10002, "10000 pips (1.00% = 100 bps) fee mismatch");
    }

    /// Regression (`SWAP-012`): 512-bit K-invariant comparison handles high `uint128` reserves (`4e35`) without overflow.
    function testHighReserveMul512KCheck() external pure {
        uint256 r0 = 400_000_000_000_000_000_000_000_000_000_000_000; // 4e35 (fits in uint128, r0*r1*1e6 overflows u256!)
        uint256 r1 = 400_000_000_000_000_000_000_000_000_000_000_000;
        uint256 amtIn = 1_000_000_000_000_000_000_000_000; // 1e24
        uint256 amtOut = 996_000_000_000_000_000_000_000;  // safely under 0.30% output
        uint256 bal0Adj = (r0 + amtIn) * 1000 - amtIn * 3;
        uint256 bal1Adj = (r1 - amtOut) * 1000;
        (uint256 lhsHi, uint256 lhsLo) = FixedPointMath.mul512(bal0Adj, bal1Adj);
        (uint256 rhsHi, uint256 rhsLo) = FixedPointMath.mul512(r0 * 1000, r1 * 1000);
        require(lhsHi > rhsHi || (lhsHi == rhsHi && lhsLo >= rhsLo), "512-bit K check failed");
    }
}
