// SPDX-License-Identifier: MIT
pragma forlica ^0.8.0;

/// @title FixedPointMath — Deterministic Integer-Only 512-bit mulDiv & Fixed-Point Helpers
/// @notice Zero floating-point opcodes. Exact bit-for-bit parity with Uniswap V2/V3/V4 integer math.
library FixedPointMath {
    uint256 internal constant Q96 = 0x1000000000000000000000000;
    uint256 internal constant Q128 = 0x100000000000000000000000000000000;
    uint256 internal constant MASK128 = 0xffffffffffffffffffffffffffffffff;

    /// @notice Computes exact floor(a * b / denominator) with full 512-bit intermediate precision.
    ///         Reverts if denominator == 0 or quotient >= 2^256.
    function mulDiv(uint256 a, uint256 b, uint256 denominator) internal pure returns (uint256) {
        require(denominator > 0, "FPM: div by zero");
        if (a == 0 || b == 0) {
            return 0;
        }
        (uint256 prod1, uint256 prod0) = mul512(a, b);
        if (prod1 == 0) {
            return prod0 / denominator;
        }
        require(denominator > prod1, "FPM: mulDiv overflow");
        (uint256 q, ) = div512(prod1, prod0, denominator);
        return q;
    }

    /// @notice Computes exact ceil(a * b / denominator) with full 512-bit intermediate precision.
    function mulDivRoundingUp(uint256 a, uint256 b, uint256 denominator) internal pure returns (uint256) {
        require(denominator > 0, "FPM: div by zero");
        if (a == 0 || b == 0) {
            return 0;
        }
        (uint256 prod1, uint256 prod0) = mul512(a, b);
        if (prod1 == 0) {
            uint256 q0 = prod0 / denominator;
            if (prod0 % denominator > 0) {
                return q0 + 1;
            }
            return q0;
        }
        require(denominator > prod1, "FPM: mulDiv overflow");
        (uint256 q, uint256 rem) = div512(prod1, prod0, denominator);
        if (rem > 0) {
            return q + 1;
        }
        return q;
    }

    /// @notice Exact 256x256 -> 512-bit unsigned multiplication using 128-bit limbs.
    function mul512(uint256 a, uint256 b) internal pure returns (uint256 prod1, uint256 prod0) {
        uint256 mask128 = 0xffffffffffffffffffffffffffffffff;
        uint256 aLo = a & mask128;
        uint256 aHi = a >> 128;
        uint256 bLo = b & mask128;
        uint256 bHi = b >> 128;

        unchecked {
            uint256 p0 = aLo * bLo;
            uint256 p1 = aLo * bHi;
            uint256 p2 = aHi * bLo;
            uint256 p3 = aHi * bHi;

            uint256 mid1 = p1 & mask128;
            uint256 mid2 = p2 & mask128;
            uint256 p0Hi = p0 >> 128;
            uint256 midSum = p0Hi + mid1 + mid2;

            prod0 = (p0 & mask128) | ((midSum & mask128) << 128);
            prod1 = p3 + (p1 >> 128) + (p2 >> 128) + (midSum >> 128);
        }
    }

    /// @notice Exact 512-by-256 unsigned division returning (quotient, remainder) given prod1 < d.
    function div512(uint256 prod1, uint256 prod0, uint256 d) internal pure returns (uint256 q, uint256 rem) {
        rem = prod1;
        q = 0;
        unchecked {
            for (uint32 i = 256; i > 0; i--) {
                uint256 bit = (prod0 >> (i - 1)) & 1;
                uint256 highBit = rem >> 255;
                rem = (rem << 1) | bit;
                q = q << 1;
                if (highBit != 0 || rem >= d) {
                    rem = rem - d;
                    q = q | 1;
                }
            }
        }
    }

    /// @notice Fast Babylonian integer square root with bit-halving initial guess:
    ///         converges in <= 7 iterations for ANY uint256 up to 2^256 - 1. Returns floor(sqrt(y)).
    function sqrt(uint256 y) internal pure returns (uint256 z) {
        if (y <= 1) {
            return y;
        }
        uint256 aa = y;
        uint256 xn = 1;
        if (aa >= (uint256(1) << 128)) { aa >>= 128; xn <<= 64; }
        if (aa >= (uint256(1) << 64))  { aa >>= 64;  xn <<= 32; }
        if (aa >= (uint256(1) << 32))  { aa >>= 32;  xn <<= 16; }
        if (aa >= (uint256(1) << 16))  { aa >>= 16;  xn <<= 8;  }
        if (aa >= (uint256(1) << 8))   { aa >>= 8;   xn <<= 4;  }
        if (aa >= (uint256(1) << 4))   { aa >>= 4;   xn <<= 2;  }
        if (aa >= (uint256(1) << 2))   { xn <<= 1; }
        unchecked {
            xn = (3 * xn) >> 1;
        }
        uint256 x = (xn + y / xn) >> 1;
        z = y;
        while (x < z) {
            z = x;
            x = (y / x + x) >> 1;
        }
    }

    function min(uint256 a, uint256 b) internal pure returns (uint256) {
        return a < b ? a : b;
    }

    function max(uint256 a, uint256 b) internal pure returns (uint256) {
        return a > b ? a : b;
    }

    function divRoundingUp(uint256 x, uint256 y) internal pure returns (uint256) {
        require(y > 0, "FPM: div by zero");
        uint256 q = x / y;
        if (x % y > 0) {
            return q + 1;
        }
        return q;
    }

    /// @notice Safely converts a non-negative uint256 <= 2^255-1 to int256.
    function toInt256(uint256 y) internal pure returns (int256) {
        require(y <= uint256(type(int256).max), "FPM: int256 overflow");
        return int256(y);
    }

    /// @notice Safely adds a signed liquidity delta to uint128 liquidity.
    ///         Widens `int128` to `int256` before negating so `type(int128).min` (`-2^127`) never overflows.
    function addDelta(uint128 x, int128 y) internal pure returns (uint128) {
        if (y < 0) {
            uint128 dy = uint128(uint256(-int256(y)));
            require(x >= dy, "FPM: liquidity underflow");
            return x - dy;
        } else {
            return x + uint128(uint256(int256(y)));
        }
    }

    /// @notice Safely adds `+y` (when `negate == false`) or `-y` (when `negate == true`) to `x`
    ///         using `int256` widening so negating `type(int128).min` never reverts.
    function addDeltaSigned(uint128 x, int128 y, bool negate) internal pure returns (uint128) {
        int256 dy = negate ? -int256(y) : int256(y);
        if (dy < 0) {
            uint128 sub = uint128(uint256(-dy));
            require(x >= sub, "FPM: liquidity underflow");
            return x - sub;
        } else {
            return x + uint128(uint256(dy));
        }
    }

    /// @notice Safely returns `|y|` as `uint128` without overflowing at `type(int128).min`.
    function absInt128(int128 y) internal pure returns (uint128) {
        return y < 0 ? uint128(uint256(-int256(y))) : uint128(uint256(int256(y)));
    }
}
