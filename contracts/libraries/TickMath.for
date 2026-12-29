// SPDX-License-Identifier: MIT
pragma forlica ^0.8.0;

/// @title TickMath — Exact Integer-Only Uniswap V3/V4 Q64.96 Tick ↔ sqrtPriceX96 Math
/// @notice Computes sqrt(1.0001^tick) * 2^96 using exact binary-decomposed Q128.128 constants
///         with zero floating-point opcodes and exact monotonic inverse via binary search.
library TickMath {
    int32 internal constant MIN_TICK = -887272;
    int32 internal constant MAX_TICK = 887272;

    uint256 internal constant MIN_SQRT_RATIO = 4295128739;
    uint256 internal constant MAX_SQRT_RATIO = 1461446703485210103287273052203988822378723970342;

    /// @notice Computes exact sqrt(1.0001^tick) * 2^96 for tick in [MIN_TICK, MAX_TICK].
    function getSqrtRatioAtTick(int32 tick) internal pure returns (uint256 sqrtPriceX96) {
        require(tick >= -887272 && tick <= 887272, "TM: tick out of range");
        uint32 absTick = tick < 0 ? uint32(-tick) : uint32(tick);

        uint256 ratio = (absTick & 0x1) != 0
            ? 0xfffcb933bd6fad37aa2d162d1a594001
            : 0x100000000000000000000000000000000;

        unchecked {
            if ((absTick & 0x2) != 0) ratio = (ratio * 0xfff97272373d413259a46990580e213a) >> 128;
            if ((absTick & 0x4) != 0) ratio = (ratio * 0xfff2e50f5f656932ef12357cf3c7fdcc) >> 128;
            if ((absTick & 0x8) != 0) ratio = (ratio * 0xffe5caca7e10e4e61c3624eaa0941cd0) >> 128;
            if ((absTick & 0x10) != 0) ratio = (ratio * 0xffcb9843d60f6159c9db58835c926644) >> 128;
            if ((absTick & 0x20) != 0) ratio = (ratio * 0xff973b41fa98c081472e6896dfb254c0) >> 128;
            if ((absTick & 0x40) != 0) ratio = (ratio * 0xff2ea16466c96a3843ec78b326b52861) >> 128;
            if ((absTick & 0x80) != 0) ratio = (ratio * 0xfe5dee046a99a2a811c461f1969c3053) >> 128;
            if ((absTick & 0x100) != 0) ratio = (ratio * 0xfcbe86c7900a88aedcffc83b479aa3a4) >> 128;
            if ((absTick & 0x200) != 0) ratio = (ratio * 0xf987a7253ac413176f2b074cf7815e54) >> 128;
            if ((absTick & 0x400) != 0) ratio = (ratio * 0xf3392b0822b70005940c7a398e4b70f3) >> 128;
            if ((absTick & 0x800) != 0) ratio = (ratio * 0xe7159475a2c29b7443b29c7fa6e889d9) >> 128;
            if ((absTick & 0x1000) != 0) ratio = (ratio * 0xd097f3bdfd2022b8845ad8f792aa5825) >> 128;
            if ((absTick & 0x2000) != 0) ratio = (ratio * 0xa9f746462d870fdf8a65dc1f90e061e5) >> 128;
            if ((absTick & 0x4000) != 0) ratio = (ratio * 0x70d869a156d2a1b890bb3df62baf32f7) >> 128;
            if ((absTick & 0x8000) != 0) ratio = (ratio * 0x31be135f97d08fd981231505542fcfa6) >> 128;
            if ((absTick & 0x10000) != 0) ratio = (ratio * 0x9aa508b5b7a84e1c677de54f3e99bc9) >> 128;
            if ((absTick & 0x20000) != 0) ratio = (ratio * 0x5d6af8dedb81196699c329225ee604) >> 128;
            if ((absTick & 0x40000) != 0) ratio = (ratio * 0x2216e584f5fa1ea926041bedfe98) >> 128;
            if ((absTick & 0x80000) != 0) ratio = (ratio * 0x48a170391f7dc42444e8fa2) >> 128;

            if (tick > 0) {
                ratio = type(uint256).max / ratio;
            }

            uint256 rem = ratio & 0xffffffff;
            sqrtPriceX96 = (ratio >> 32) + (rem == 0 ? 0 : 1);
        }
    }

    /// @notice Computes the greatest tick such that getSqrtRatioAtTick(tick) <= sqrtPriceX96.
    ///         Guaranteed exact by monotonic binary search over [MIN_TICK, MAX_TICK].
    function getTickAtSqrtRatio(uint256 sqrtPriceX96) internal pure returns (int32) {
        require(
            sqrtPriceX96 >= 4295128739 && sqrtPriceX96 < 1461446703485210103287273052203988822378723970342,
            "TM: ratio out of range"
        );
        int32 lo = -887272;
        int32 hi = 887272;
        while (lo < hi) {
            int32 mid = lo + ((hi - lo + 1) / 2);
            if (getSqrtRatioAtTick(mid) <= sqrtPriceX96) {
                lo = mid;
            } else {
                hi = mid - 1;
            }
        }
        return lo;
    }
}
