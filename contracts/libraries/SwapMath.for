// SPDX-License-Identifier: MIT
pragma forlica ^0.8.0;

import "./FixedPointMath.for";

/// @title SwapMath — Exact Uniswap V3/V4 Concentrated Liquidity Delta & Step Equations
/// @notice Deterministic integer-only Q64.96 curve mathematics with conservative pool-favoring rounding.
library SwapMath {
    uint256 internal constant Q96 = 0x1000000000000000000000000;
    uint256 internal constant MAX_FEE_PIPS = 1000000;

    /// @notice Calculates amount0 delta between sqrtRatioAX96 and sqrtRatioBX96 for liquidity L.
    function getAmount0Delta(
        uint256 sqrtRatioAX96,
        uint256 sqrtRatioBX96,
        uint128 liquidity,
        bool roundUp
    ) internal pure returns (uint256) {
        if (sqrtRatioAX96 > sqrtRatioBX96) {
            uint256 t = sqrtRatioAX96;
            sqrtRatioAX96 = sqrtRatioBX96;
            sqrtRatioBX96 = t;
        }
        require(sqrtRatioAX96 > 0, "SM: zero sqrtRatioA");
        uint256 numerator1 = uint256(liquidity) << 96;
        uint256 numerator2 = sqrtRatioBX96 - sqrtRatioAX96;
        if (roundUp) {
            return FixedPointMath.divRoundingUp(
                FixedPointMath.mulDivRoundingUp(numerator1, numerator2, sqrtRatioBX96),
                sqrtRatioAX96
            );
        } else {
            return FixedPointMath.mulDiv(numerator1, numerator2, sqrtRatioBX96) / sqrtRatioAX96;
        }
    }

    /// @notice Calculates amount1 delta between sqrtRatioAX96 and sqrtRatioBX96 for liquidity L.
    function getAmount1Delta(
        uint256 sqrtRatioAX96,
        uint256 sqrtRatioBX96,
        uint128 liquidity,
        bool roundUp
    ) internal pure returns (uint256) {
        if (sqrtRatioAX96 > sqrtRatioBX96) {
            uint256 t = sqrtRatioAX96;
            sqrtRatioAX96 = sqrtRatioBX96;
            sqrtRatioBX96 = t;
        }
        uint256 diff = sqrtRatioBX96 - sqrtRatioAX96;
        uint256 q96 = 0x1000000000000000000000000;
        if (roundUp) {
            return FixedPointMath.mulDivRoundingUp(uint256(liquidity), diff, q96);
        } else {
            return FixedPointMath.mulDiv(uint256(liquidity), diff, q96);
        }
    }

    function getNextSqrtPriceFromAmount0RoundingUp(
        uint256 sqrtPX96,
        uint128 liquidity,
        uint256 amount,
        bool add
    ) internal pure returns (uint256) {
        if (amount == 0) {
            return sqrtPX96;
        }
        uint256 numerator1 = uint256(liquidity) << 96;
        if (add) {
            uint256 prodAdd;
            unchecked {
                prodAdd = amount * sqrtPX96;
            }
            if (prodAdd / amount == sqrtPX96) {
                uint256 denomAdd;
                unchecked {
                    denomAdd = numerator1 + prodAdd;
                }
                if (denomAdd >= numerator1) {
                    return FixedPointMath.mulDivRoundingUp(numerator1, sqrtPX96, denomAdd);
                }
            }
            return FixedPointMath.divRoundingUp(numerator1, (numerator1 / sqrtPX96) + amount);
        } else {
            uint256 prodSub;
            unchecked {
                prodSub = amount * sqrtPX96;
            }
            require(prodSub / amount == sqrtPX96 && numerator1 > prodSub, "SM: price underflow");
            uint256 denomSub = numerator1 - prodSub;
            return FixedPointMath.mulDivRoundingUp(numerator1, sqrtPX96, denomSub);
        }
    }

    function getNextSqrtPriceFromAmount1RoundingDown(
        uint256 sqrtPX96,
        uint128 liquidity,
        uint256 amount,
        bool add
    ) internal pure returns (uint256) {
        uint256 q96 = 0x1000000000000000000000000;
        if (add) {
            uint256 qAdd = FixedPointMath.mulDiv(amount, q96, uint256(liquidity));
            return sqrtPX96 + qAdd;
        } else {
            uint256 qSub = FixedPointMath.mulDivRoundingUp(amount, q96, uint256(liquidity));
            require(sqrtPX96 > qSub, "SM: price underflow");
            return sqrtPX96 - qSub;
        }
    }

    function getNextSqrtPriceFromInput(
        uint256 sqrtPX96,
        uint128 liquidity,
        uint256 amountIn,
        bool zeroForOne
    ) internal pure returns (uint256) {
        require(sqrtPX96 > 0 && liquidity > 0, "SM: zero price/liq");
        if (zeroForOne) {
            return getNextSqrtPriceFromAmount0RoundingUp(sqrtPX96, liquidity, amountIn, true);
        } else {
            return getNextSqrtPriceFromAmount1RoundingDown(sqrtPX96, liquidity, amountIn, true);
        }
    }

    function getNextSqrtPriceFromOutput(
        uint256 sqrtPX96,
        uint128 liquidity,
        uint256 amountOut,
        bool zeroForOne
    ) internal pure returns (uint256) {
        require(sqrtPX96 > 0 && liquidity > 0, "SM: zero price/liq");
        if (zeroForOne) {
            return getNextSqrtPriceFromAmount1RoundingDown(sqrtPX96, liquidity, amountOut, false);
        } else {
            return getNextSqrtPriceFromAmount0RoundingUp(sqrtPX96, liquidity, amountOut, false);
        }
    }

    /// @notice Computes a single concentrated-liquidity swap step within one active tick range.
    ///         Supports exact input (`amountRemaining >= 0`) and exact output (`amountRemaining < 0`).
    ///         `feePips` is denominated in hundredths of a basis point (millionths, strictly `< 1_000_000`).
    function computeSwapStep(
        uint256 sqrtRatioCurrentX96,
        uint256 sqrtRatioTargetX96,
        uint128 liquidity,
        int256 amountRemaining,
        uint32 feePips
    ) internal pure returns (uint256 sqrtRatioNextX96, uint256 amountIn, uint256 amountOut, uint256 feeAmount) {
        require(feePips < 1000000, "SM: bad fee");
        bool zeroForOne = sqrtRatioCurrentX96 >= sqrtRatioTargetX96;
        bool exactIn = amountRemaining >= 0;
        uint256 maxFee = 1000000;
        uint256 feeComp = maxFee - uint256(feePips);

        if (exactIn) {
            uint256 amountRemainingLessFee = FixedPointMath.mulDiv(uint256(amountRemaining), feeComp, maxFee);
            amountIn = zeroForOne
                ? getAmount0Delta(sqrtRatioTargetX96, sqrtRatioCurrentX96, liquidity, true)
                : getAmount1Delta(sqrtRatioCurrentX96, sqrtRatioTargetX96, liquidity, true);
            if (amountRemainingLessFee >= amountIn) {
                sqrtRatioNextX96 = sqrtRatioTargetX96;
            } else {
                sqrtRatioNextX96 = getNextSqrtPriceFromInput(
                    sqrtRatioCurrentX96,
                    liquidity,
                    amountRemainingLessFee,
                    zeroForOne
                );
            }
        } else {
            amountOut = zeroForOne
                ? getAmount1Delta(sqrtRatioTargetX96, sqrtRatioCurrentX96, liquidity, false)
                : getAmount0Delta(sqrtRatioCurrentX96, sqrtRatioTargetX96, liquidity, false);
            uint256 absRemaining = uint256(-amountRemaining);
            if (absRemaining >= amountOut) {
                sqrtRatioNextX96 = sqrtRatioTargetX96;
            } else {
                sqrtRatioNextX96 = getNextSqrtPriceFromOutput(
                    sqrtRatioCurrentX96,
                    liquidity,
                    absRemaining,
                    zeroForOne
                );
            }
        }

        bool maxReached = sqrtRatioTargetX96 == sqrtRatioNextX96;

        if (zeroForOne) {
            amountIn = (maxReached && exactIn)
                ? amountIn
                : getAmount0Delta(sqrtRatioNextX96, sqrtRatioCurrentX96, liquidity, true);
            amountOut = (maxReached && !exactIn)
                ? amountOut
                : getAmount1Delta(sqrtRatioNextX96, sqrtRatioCurrentX96, liquidity, false);
        } else {
            amountIn = (maxReached && exactIn)
                ? amountIn
                : getAmount1Delta(sqrtRatioCurrentX96, sqrtRatioNextX96, liquidity, true);
            amountOut = (maxReached && !exactIn)
                ? amountOut
                : getAmount0Delta(sqrtRatioCurrentX96, sqrtRatioNextX96, liquidity, false);
        }

        if (!exactIn && amountOut > uint256(-amountRemaining)) {
            amountOut = uint256(-amountRemaining);
        }

        if (exactIn && sqrtRatioNextX96 != sqrtRatioTargetX96) {
            feeAmount = uint256(amountRemaining) - amountIn;
        } else {
            feeAmount = FixedPointMath.mulDivRoundingUp(amountIn, uint256(feePips), feeComp);
        }
    }
}
