// SPDX-License-Identifier: MIT
pragma forlica ^0.9.0;

import "../interfaces/IFRC165.for";
import "../interfaces/IFortSwapVault.for";
import "../interfaces/IFortSwapV3.for";
import "../libraries/FixedPointMath.for";
import "../libraries/TickMath.for";
import "../libraries/SwapMath.for";

/// @title FortSwapV3Pool — Core Concentrated Liquidity AMM for Any FRC-20 / WFORT / FRC-34 Pair
/// @notice Faithful integer-only Uniswap V3 pool:
///         - Exact Q64.96 `sqrtPriceX96` + `TickMath` + `SwapMath.computeSwapStep` (`fee` in millionths / pips, `< 1_000_000`)
///         - Compressed 256-bit `tickBitmap` with `maxLiquidityPerTick`, deferred tick clearing, and Q128.128 fee growth
///         - Millisecond-precision `int128` TWAP `tickCumulative` oracle ring buffer
///         - Universal `ShieldedAssetVault` settlement supporting ANY FRC-20, WFORT, FRC-34Escrow, or Legacy FRC-34
///           with MEV-safe intent-bound funding (`consumeBoundFunding`), `collectTo`, `collectToTokenClaims`, and `swapToTokenClaim`.
///         - Note: Direct `collect`/`swap` use `poolDisburseDirect` (which intentionally rejects bare EOA tags for FRC-34Escrow
///           to prevent stranded escrow); FRC-34 users exit via `collectToTokenClaims`/`swapToTokenClaim` (B6) or `*ToShieldedClaim` (B3).
contract FortSwapV3Pool is IFortSwapV3Pool, IFRC165 {
    uint256 private constant Q128 = 0x100000000000000000000000000000000;
    uint16 private constant MAX_OBS = 64;
    int32 private constant MIN_TICK = -887272;
    int32 private constant MAX_TICK = 887272;
    uint256 private constant MIN_SQRT_RATIO = 4295128739;
    uint256 private constant MAX_SQRT_RATIO = 1461446703485210103287273052203988822378723970342;

    struct TickInfo {
        uint128 liquidityGross;
        int128 liquidityNet;
        uint256 feeGrowthOutside0X128;
        uint256 feeGrowthOutside1X128;
        bool initialized;
    }

    struct PositionInfo {
        uint128 liquidity;
        uint256 feeGrowthInside0LastX128;
        uint256 feeGrowthInside1LastX128;
        uint128 tokensOwed0;
        uint128 tokensOwed1;
    }

    struct Observation {
        uint64 blockTimestamp;
        int128 tickCumulative;
        bool initialized;
    }

    address public factory;
    address public vault;
    address public token0;
    address public token1;
    uint32 public fee;
    int32 public tickSpacing;
    uint128 public maxLiquidityPerTick;

    uint256 private _sqrtPriceX96;
    int32 private _tick;
    uint16 private _obsIndex;
    uint16 private _obsCardinality;
    uint8 private _feeProtocol;
    uint8 private _unlocked;

    uint128 public liquidity;
    uint256 public feeGrowthGlobal0X128;
    uint256 public feeGrowthGlobal1X128;

    uint128 private trackedReserve0;
    uint128 private trackedReserve1;

    mapping(int32 => TickInfo) private ticks;
    mapping(int32 => uint256) private tickBitmap;
    mapping(bytes32 => PositionInfo) private positions;
    mapping(uint16 => Observation) private observations;

    event Initialize(uint256 sqrtPriceX96, int32 tick);
    event Mint(bytes32 indexed positionKey, int32 indexed tickLower, int32 indexed tickUpper, uint128 amount, uint256 amount0, uint256 amount1);
    event Burn(bytes32 indexed positionKey, int32 indexed tickLower, int32 indexed tickUpper, uint128 amount, uint256 amount0, uint256 amount1);
    event Collect(bytes32 indexed positionKey, int32 tickLower, int32 tickUpper, uint128 amount0, uint128 amount1);
    event Swap(tag40 indexed sender, int256 amount0, int256 amount1, uint256 sqrtPriceX96, uint128 liquidity, int32 tick);

    modifier lock() {
        require(_unlocked == 1, "V3: LOK");
        _unlocked = 0;
        _;
        _unlocked = 1;
    }

    function _toUint128(uint256 x) internal pure returns (uint128) {
        require(x <= uint256(type(uint128).max), "V3: u128 overflow");
        return uint128(x);
    }

    function _checkDeadline(uint64 deadlineMs) internal view {
        require(block.timestamp <= deadlineMs, "V3: EXP");
    }

    constructor(address _vault, address _token0, address _token1, uint32 _fee, int32 _tickSpacing, uint64 _chainId) {
        require(_token0 != address(0) && _token1 != address(0), "V3: zero token");
        require(_fee < 1000000 && _tickSpacing > 0, "V3: bad params");
        factory = address(msg.sender);
        vault = _vault;
        token0 = _token0;
        token1 = _token1;
        fee = _fee;
        tickSpacing = _tickSpacing;
        int32 minT = (MIN_TICK / _tickSpacing) * _tickSpacing;
        int32 maxT = (MAX_TICK / _tickSpacing) * _tickSpacing;
        uint256 numTicks = uint256(int256((maxT - minT) / _tickSpacing)) + 1;
        maxLiquidityPerTick = uint128(uint256(type(uint128).max) / numTicks);
        _unlocked = 1;
        if (_chainId == 0) {
            _feeProtocol = 0;
        }
    }

    function slot0()
        external
        view
        returns (
            uint256 sqrtPriceX96,
            int32 tick,
            uint16 observationIndex,
            uint16 observationCardinality,
            uint8 feeProtocol,
            bool unlocked
        )
    {
        return (_sqrtPriceX96, _tick, _obsIndex, _obsCardinality, _feeProtocol, _unlocked == 1);
    }

    function getPosition(bytes32 posKey) external view returns (uint128 liq, uint128 owed0, uint128 owed1) {
        PositionInfo memory p = positions[posKey];
        return (p.liquidity, p.tokensOwed0, p.tokensOwed1);
    }

    function getTickLiquidity(int32 tick) external view returns (uint128 gross, int128 net, bool initialized) {
        TickInfo memory t = ticks[tick];
        return (t.liquidityGross, t.liquidityNet, t.initialized);
    }

    function getObservation(uint16 index) external view returns (uint64 blockTimestamp, int128 tickCumulative, bool initialized) {
        Observation memory o = observations[index];
        return (o.blockTimestamp, o.tickCumulative, o.initialized);
    }

    function initialize(uint256 sqrtPriceX96) external {
        require(_sqrtPriceX96 == 0, "V3: AI");
        int32 initialTick = TickMath.getTickAtSqrtRatio(sqrtPriceX96);
        _sqrtPriceX96 = sqrtPriceX96;
        _tick = initialTick;
        _obsIndex = 0;
        _obsCardinality = 1;
        observations[0] = Observation({
            blockTimestamp: block.timestamp,
            tickCumulative: 0,
            initialized: true
        });
        emit Initialize(sqrtPriceX96, initialTick);
    }

    function _writeObservation(int32 prevTick) internal {
        uint64 ts = block.timestamp;
        Observation memory last = observations[_obsIndex];
        if (ts > last.blockTimestamp) {
            uint64 deltaMs = ts - last.blockTimestamp;
            int128 nextCum = last.tickCumulative + (int128(prevTick) * int128(uint128(deltaMs)));
            uint16 nextIdx = (_obsIndex + 1) % MAX_OBS;
            observations[nextIdx] = Observation({
                blockTimestamp: ts,
                tickCumulative: nextCum,
                initialized: true
            });
            _obsIndex = nextIdx;
            if (_obsCardinality < MAX_OBS) {
                _obsCardinality += 1;
            }
        }
    }

    function _compressTick(int32 tick) internal view returns (int32) {
        int32 compressed = tick / tickSpacing;
        if (tick < 0 && (tick % tickSpacing) != 0) {
            compressed -= 1;
        }
        return compressed;
    }

    function _tickWordAndBit(int32 compressed) internal pure returns (int32 wordPos, uint8 bitPos) {
        int32 w = compressed >> 8;
        int32 rem = compressed - (w * 256);
        if (rem < 0) {
            w -= 1;
            rem += 256;
        }
        return (w, uint8(uint32(rem)));
    }

    function _flipTick(int32 tick) internal {
        require(tick % tickSpacing == 0, "V3: spacing");
        int32 compressed = tick / tickSpacing;
        (int32 wordPos, uint8 bitPos) = _tickWordAndBit(compressed);
        tickBitmap[wordPos] = tickBitmap[wordPos] ^ (uint256(1) << uint256(bitPos));
    }

    function _msb256(uint256 x) internal pure returns (uint8 r) {
        r = 0;
        if (x >= (uint256(1) << 128)) { x >>= 128; r += 128; }
        if (x >= (uint256(1) << 64)) { x >>= 64; r += 64; }
        if (x >= (uint256(1) << 32)) { x >>= 32; r += 32; }
        if (x >= (uint256(1) << 16)) { x >>= 16; r += 16; }
        if (x >= (uint256(1) << 8)) { x >>= 8; r += 8; }
        if (x >= (uint256(1) << 4)) { x >>= 4; r += 4; }
        if (x >= (uint256(1) << 2)) { x >>= 2; r += 2; }
        if (x >= 2) { r += 1; }
    }

    function _lsb256(uint256 x) internal pure returns (uint8 r) {
        r = 255;
        if ((x & 0xffffffffffffffffffffffffffffffff) > 0) { r -= 128; } else { x >>= 128; }
        if ((x & 0xffffffffffffffff) > 0) { r -= 64; } else { x >>= 64; }
        if ((x & 0xffffffff) > 0) { r -= 32; } else { x >>= 32; }
        if ((x & 0xffff) > 0) { r -= 16; } else { x >>= 16; }
        if ((x & 0xff) > 0) { r -= 8; } else { x >>= 8; }
        if ((x & 0xf) > 0) { r -= 4; } else { x >>= 4; }
        if ((x & 0x3) > 0) { r -= 2; } else { x >>= 2; }
        if ((x & 0x1) > 0) { r -= 1; }
    }

    function _nextInitializedTickWithinOneWord(int32 tick, bool lte) internal view returns (int32 next, bool initialized) {
        int32 compressed = _compressTick(tick);
        if (lte) {
            (int32 wordPos, uint8 bitPos) = _tickWordAndBit(compressed);
            uint256 mask = (uint256(1) << uint256(bitPos)) - 1 + (uint256(1) << uint256(bitPos));
            uint256 masked = tickBitmap[wordPos] & mask;
            initialized = masked != 0;
            if (initialized) {
                uint8 msb = _msb256(masked);
                next = (compressed - int32(uint32(bitPos - msb))) * tickSpacing;
            } else {
                next = (compressed - int32(uint32(bitPos))) * tickSpacing;
            }
        } else {
            int32 compNext = compressed + 1;
            (int32 wordPosR, uint8 bitPosR) = _tickWordAndBit(compNext);
            uint256 maskR = ~((uint256(1) << uint256(bitPosR)) - 1);
            uint256 maskedR = tickBitmap[wordPosR] & maskR;
            initialized = maskedR != 0;
            if (initialized) {
                uint8 lsb = _lsb256(maskedR);
                next = (compNext + int32(uint32(lsb - bitPosR))) * tickSpacing;
            } else {
                next = (compNext + int32(uint32(255 - bitPosR))) * tickSpacing;
            }
        }
    }

    function _updateTick(int32 tick, int32 tickCurrent, int128 liquidityDelta, bool upper) internal returns (bool flipped) {
        TickInfo memory info = ticks[tick];
        uint128 liqBefore = info.liquidityGross;
        uint128 liqAfter = FixedPointMath.addDelta(liqBefore, liquidityDelta);
        require(liqAfter <= maxLiquidityPerTick, "LO");
        flipped = (liqAfter == 0) != (liqBefore == 0);
        if (liqBefore == 0) {
            if (tick <= tickCurrent) {
                info.feeGrowthOutside0X128 = feeGrowthGlobal0X128;
                info.feeGrowthOutside1X128 = feeGrowthGlobal1X128;
            }
            info.initialized = true;
        }
        info.liquidityGross = liqAfter;
        info.liquidityNet = upper ? (info.liquidityNet - liquidityDelta) : (info.liquidityNet + liquidityDelta);
        // NOTE (`SWAP-003` / Astra `SWAP-001`): NEVER clear `feeGrowthOutside*` here!
        // Empty ticks are cleared strictly AFTER `_getFeeGrowthInside` settles the departing position's fees.
        ticks[tick] = info;
    }

    function _clearTick(int32 tick) internal {
        ticks[tick] = TickInfo({
            liquidityGross: 0,
            liquidityNet: 0,
            feeGrowthOutside0X128: 0,
            feeGrowthOutside1X128: 0,
            initialized: false
        });
    }

    function _getFeeGrowthInside(int32 tickLower, int32 tickUpper, int32 tickCurrent)
        internal
        view
        returns (uint256 feeGrowthInside0X128, uint256 feeGrowthInside1X128)
    {
        TickInfo memory lower = ticks[tickLower];
        TickInfo memory upper = ticks[tickUpper];
        uint256 below0;
        uint256 below1;
        uint256 above0;
        uint256 above1;
        unchecked {
            if (tickCurrent >= tickLower) {
                below0 = lower.feeGrowthOutside0X128;
                below1 = lower.feeGrowthOutside1X128;
            } else {
                below0 = feeGrowthGlobal0X128 - lower.feeGrowthOutside0X128;
                below1 = feeGrowthGlobal1X128 - lower.feeGrowthOutside1X128;
            }
            if (tickCurrent < tickUpper) {
                above0 = upper.feeGrowthOutside0X128;
                above1 = upper.feeGrowthOutside1X128;
            } else {
                above0 = feeGrowthGlobal0X128 - upper.feeGrowthOutside0X128;
                above1 = feeGrowthGlobal1X128 - upper.feeGrowthOutside1X128;
            }
            feeGrowthInside0X128 = feeGrowthGlobal0X128 - below0 - above0;
            feeGrowthInside1X128 = feeGrowthGlobal1X128 - below1 - above1;
        }
    }

    function _modifyPosition(bytes32 positionKey, int32 tickLower, int32 tickUpper, int128 liquidityDelta)
        internal
        returns (int256 amount0, int256 amount1)
    {
        require(_sqrtPriceX96 != 0, "V3: uninit");
        require(tickLower < tickUpper && tickLower >= MIN_TICK && tickUpper <= MAX_TICK, "V3: ticks");
        require(tickLower % tickSpacing == 0 && tickUpper % tickSpacing == 0, "V3: spacing");

        int32 curTick = _tick;
        bool flippedLower = false;
        bool flippedUpper = false;
        if (liquidityDelta != 0) {
            flippedLower = _updateTick(tickLower, curTick, liquidityDelta, false);
            flippedUpper = _updateTick(tickUpper, curTick, liquidityDelta, true);
            if (flippedLower) { _flipTick(tickLower); }
            if (flippedUpper) { _flipTick(tickUpper); }
        }

        (uint256 fg0, uint256 fg1) = _getFeeGrowthInside(tickLower, tickUpper, curTick);
        PositionInfo memory pos = positions[positionKey];
        if (pos.liquidity > 0) {
            uint256 d0;
            uint256 d1;
            unchecked {
                d0 = fg0 - pos.feeGrowthInside0LastX128;
                d1 = fg1 - pos.feeGrowthInside1LastX128;
            }
            pos.tokensOwed0 += _toUint128(FixedPointMath.mulDiv(d0, uint256(pos.liquidity), Q128));
            pos.tokensOwed1 += _toUint128(FixedPointMath.mulDiv(d1, uint256(pos.liquidity), Q128));
        }

        pos.liquidity = FixedPointMath.addDelta(pos.liquidity, liquidityDelta);
        pos.feeGrowthInside0LastX128 = fg0;
        pos.feeGrowthInside1LastX128 = fg1;

        // Clear empty boundary ticks strictly AFTER `_getFeeGrowthInside` and position fee credit!
        if (liquidityDelta < 0) {
            if (flippedLower) { _clearTick(tickLower); }
            if (flippedUpper) { _clearTick(tickUpper); }
        }

        if (liquidityDelta != 0) {
            uint256 sqrtLower = TickMath.getSqrtRatioAtTick(tickLower);
            uint256 sqrtUpper = TickMath.getSqrtRatioAtTick(tickUpper);
            bool adding = liquidityDelta > 0;
            uint128 absLiq = FixedPointMath.absInt128(liquidityDelta);
            uint256 a0 = 0;
            uint256 a1 = 0;
            if (curTick < tickLower) {
                a0 = SwapMath.getAmount0Delta(sqrtLower, sqrtUpper, absLiq, adding);
            } else if (curTick < tickUpper) {
                a0 = SwapMath.getAmount0Delta(_sqrtPriceX96, sqrtUpper, absLiq, adding);
                a1 = SwapMath.getAmount1Delta(sqrtLower, _sqrtPriceX96, absLiq, adding);
                liquidity = FixedPointMath.addDelta(liquidity, liquidityDelta);
            } else {
                a1 = SwapMath.getAmount1Delta(sqrtLower, sqrtUpper, absLiq, adding);
            }
            if (adding) {
                amount0 = FixedPointMath.toInt256(a0);
                amount1 = FixedPointMath.toInt256(a1);
            } else {
                amount0 = -FixedPointMath.toInt256(a0);
                amount1 = -FixedPointMath.toInt256(a1);
                pos.tokensOwed0 += _toUint128(a0);
                pos.tokensOwed1 += _toUint128(a1);
            }
        }
        positions[positionKey] = pos;
    }

    function _verifyVaultFunding(bytes32 intentHash, uint256 req0, uint256 req1) internal {
        uint128 r0 = _toUint128(req0);
        uint128 r1 = _toUint128(req1);
        if (r0 > 0) {
            require(IFortSwapVault(vault).boundPoolFunding(this.address, token0, intentHash) >= r0, "V3: unbound0");
            IFortSwapVault(vault).consumeBoundFunding(token0, intentHash, r0);
        } else {
            IFortSwapVault(vault).consumeBoundFunding(token0, intentHash, 0);
        }
        if (r1 > 0) {
            require(IFortSwapVault(vault).boundPoolFunding(this.address, token1, intentHash) >= r1, "V3: unbound1");
            IFortSwapVault(vault).consumeBoundFunding(token1, intentHash, r1);
        } else {
            IFortSwapVault(vault).consumeBoundFunding(token1, intentHash, 0);
        }
        uint128 bal0 = IFortSwapVault(vault).poolBalance(this.address, token0);
        uint128 bal1 = IFortSwapVault(vault).poolBalance(this.address, token1);
        require(uint256(bal0) >= uint256(trackedReserve0) + req0, "V3: fund0");
        require(uint256(bal1) >= uint256(trackedReserve1) + req1, "V3: fund1");
        trackedReserve0 += r0;
        trackedReserve1 += r1;
    }

    function _positionKey(bytes32 owner, bytes32 salt, int32 tickLower, int32 tickUpper) internal pure returns (bytes32) {
        return sha3(abi.encode(owner, salt, tickLower, tickUpper));
    }

    function mint(bytes32 salt, int32 tickLower, int32 tickUpper, uint128 amount, uint64 deadlineMs)
        external
        lock
        returns (uint256 amount0, uint256 amount1)
    {
        _checkDeadline(deadlineMs);
        require(amount > 0 && amount <= uint128(type(int128).max), "V3: bad liq");
        bytes32 callerRaw = bytes32(msg.sender);
        bytes32 posKey = _positionKey(callerRaw, salt, tickLower, tickUpper);
        (int256 d0, int256 d1) = _modifyPosition(posKey, tickLower, tickUpper, int128(amount));
        amount0 = uint256(d0);
        amount1 = uint256(d1);
        bytes32 ih = crypto.poseidon2(abi.encode(uint8(1), callerRaw, salt, tickLower, tickUpper, amount));
        _verifyVaultFunding(ih, amount0, amount1);
        emit Mint(posKey, tickLower, tickUpper, amount, amount0, amount1);
    }

    function burn(bytes32 salt, int32 tickLower, int32 tickUpper, uint128 amount, uint64 deadlineMs)
        external
        lock
        returns (uint256 amount0, uint256 amount1)
    {
        _checkDeadline(deadlineMs);
        require(amount <= uint128(type(int128).max), "V3: bad liq");
        bytes32 posKey = _positionKey(bytes32(msg.sender), salt, tickLower, tickUpper);
        (int256 d0, int256 d1) = _modifyPosition(posKey, tickLower, tickUpper, -int128(amount));
        amount0 = uint256(-d0);
        amount1 = uint256(-d1);
        emit Burn(posKey, tickLower, tickUpper, amount, amount0, amount1);
    }

    function _disburseLeg(uint8 mode, address token, bytes40 recipient, bytes32 claim, uint128 amt) internal {
        if (mode == 1) {
            require(IFortSwapVault(vault).poolEmitShieldedClaim(token, claim, amt), "V3: c");
        } else if (mode == 2) {
            require(IFortSwapVault(vault).poolDisburseToClaim(token, claim, amt), "V3: tc");
        } else {
            require(IFortSwapVault(vault).poolDisburseDirect(token, recipient, amt), "V3: d");
        }
    }

    function _collectInternal(
        bytes32 posKey,
        int32 tickLower,
        int32 tickUpper,
        uint128 amount0Requested,
        uint128 amount1Requested,
        uint8 payoutMode,
        bytes40 recipient0,
        bytes40 recipient1,
        bytes32 claim0,
        bytes32 claim1
    ) internal returns (uint128 amount0, uint128 amount1) {
        PositionInfo memory pos = positions[posKey];
        amount0 = amount0Requested > pos.tokensOwed0 ? pos.tokensOwed0 : amount0Requested;
        amount1 = amount1Requested > pos.tokensOwed1 ? pos.tokensOwed1 : amount1Requested;
        if (amount0 > 0) {
            pos.tokensOwed0 -= amount0;
            _disburseLeg(payoutMode, token0, recipient0, claim0, amount0);
            trackedReserve0 -= amount0;
        }
        if (amount1 > 0) {
            pos.tokensOwed1 -= amount1;
            _disburseLeg(payoutMode, token1, recipient1, claim1, amount1);
            trackedReserve1 -= amount1;
        }
        positions[posKey] = pos;
        emit Collect(posKey, tickLower, tickUpper, amount0, amount1);
    }

    function collect(address recipient, bytes32 salt, int32 tickLower, int32 tickUpper, uint128 amount0Requested, uint128 amount1Requested, uint64 deadlineMs)
        external
        lock
        returns (uint128 amount0, uint128 amount1)
    {
        _checkDeadline(deadlineMs);
        require(recipient != address(0), "V3: zero to");
        bytes32 posKey = _positionKey(bytes32(msg.sender), salt, tickLower, tickUpper);
        return _collectInternal(
            posKey,
            tickLower,
            tickUpper,
            amount0Requested,
            amount1Requested,
            0,
            tag40.forContract(recipient, token0),
            tag40.forContract(recipient, token1),
            bytes32(0),
            bytes32(0)
        );
    }

    /// @notice Fortitude-native collect delivering token0 to `recipient0` and token1 to `recipient1`
    ///         so EOAs with distinct per-contract scoped `tag40`s can collect both FRC-20/WFORT legs safely.
    function collectTo(
        bytes40 recipient0,
        bytes40 recipient1,
        bytes32 salt,
        int32 tickLower,
        int32 tickUpper,
        uint128 amount0Requested,
        uint128 amount1Requested,
        uint64 deadlineMs
    ) external lock returns (uint128 amount0, uint128 amount1) {
        _checkDeadline(deadlineMs);
        require(recipient0 != bytes40(0) && recipient1 != bytes40(0), "V3: zero to");
        bytes32 posKey = _positionKey(bytes32(msg.sender), salt, tickLower, tickUpper);
        return _collectInternal(posKey, tickLower, tickUpper, amount0Requested, amount1Requested, 0, recipient0, recipient1, bytes32(0), bytes32(0));
    }

    function collectToShieldedClaim(
        bytes32 salt,
        int32 tickLower,
        int32 tickUpper,
        uint128 amount0Requested,
        uint128 amount1Requested,
        bytes32 claimCommitment0,
        bytes32 claimCommitment1,
        uint64 deadlineMs
    ) external lock returns (uint128 amount0, uint128 amount1) {
        _checkDeadline(deadlineMs);
        bytes32 posKey = _positionKey(bytes32(msg.sender), salt, tickLower, tickUpper);
        return _collectInternal(posKey, tickLower, tickUpper, amount0Requested, amount1Requested, 1, bytes40(0), bytes40(0), claimCommitment0, claimCommitment1);
    }

    /// @notice Collects owed tokens via `poolDisburseToClaim` (token-level FRC-34 `openEscrowClaim` or raw 32B FRC-20 tag).
    function collectToTokenClaims(
        bytes32 salt,
        int32 tickLower,
        int32 tickUpper,
        uint128 amount0Requested,
        uint128 amount1Requested,
        bytes32 toOrClaim0,
        bytes32 toOrClaim1,
        uint64 deadlineMs
    ) external lock returns (uint128 amount0, uint128 amount1) {
        _checkDeadline(deadlineMs);
        bytes32 posKey = _positionKey(bytes32(msg.sender), salt, tickLower, tickUpper);
        return _collectInternal(posKey, tickLower, tickUpper, amount0Requested, amount1Requested, 2, bytes40(0), bytes40(0), toOrClaim0, toOrClaim1);
    }

    function _executeSwap(bool zeroForOne, int256 amountSpecified, uint256 sqrtPriceLimitX96)
        internal
        returns (int256 amount0, int256 amount1)
    {
        require(_sqrtPriceX96 != 0 && amountSpecified != 0, "V3: AS");
        uint256 curSqrt = _sqrtPriceX96;
        int32 curTick = _tick;
        uint128 curLiq = liquidity;

        if (zeroForOne) {
            require(sqrtPriceLimitX96 < curSqrt && sqrtPriceLimitX96 > MIN_SQRT_RATIO, "V3: SPL");
        } else {
            require(sqrtPriceLimitX96 > curSqrt && sqrtPriceLimitX96 < MAX_SQRT_RATIO, "V3: SPL");
        }

        _writeObservation(curTick);

        bool exactInput = amountSpecified > 0;
        int256 amountRemaining = amountSpecified;
        int256 amountCalculated = 0;
        uint256 fgGlobal = zeroForOne ? feeGrowthGlobal0X128 : feeGrowthGlobal1X128;

        while (amountRemaining != 0 && curSqrt != sqrtPriceLimitX96) {
            (int32 tickNext, bool initNext) = _nextInitializedTickWithinOneWord(curTick, zeroForOne);
            if (tickNext < MIN_TICK) { tickNext = MIN_TICK; }
            if (tickNext > MAX_TICK) { tickNext = MAX_TICK; }
            uint256 sqrtNext = TickMath.getSqrtRatioAtTick(tickNext);
            uint256 targetSqrt = (zeroForOne ? sqrtNext < sqrtPriceLimitX96 : sqrtNext > sqrtPriceLimitX96)
                ? sqrtPriceLimitX96
                : sqrtNext;

            uint256 stepStartSqrt = curSqrt;
            (uint256 nextSqrt, uint256 stepIn, uint256 stepOut, uint256 feeAmt) = SwapMath.computeSwapStep(
                curSqrt,
                targetSqrt,
                curLiq,
                amountRemaining,
                fee
            );
            curSqrt = nextSqrt;

            if (exactInput) {
                amountRemaining -= FixedPointMath.toInt256(stepIn + feeAmt);
                amountCalculated -= FixedPointMath.toInt256(stepOut);
            } else {
                amountRemaining += FixedPointMath.toInt256(stepOut);
                amountCalculated += FixedPointMath.toInt256(stepIn + feeAmt);
            }

            if (curLiq > 0 && feeAmt > 0) {
                unchecked {
                    fgGlobal += FixedPointMath.mulDiv(feeAmt, Q128, uint256(curLiq));
                }
            }

            if (curSqrt == sqrtNext) {
                if (initNext) {
                    TickInfo memory crossed = ticks[tickNext];
                    unchecked {
                        crossed.feeGrowthOutside0X128 = (zeroForOne ? fgGlobal : feeGrowthGlobal0X128) - crossed.feeGrowthOutside0X128;
                        crossed.feeGrowthOutside1X128 = (zeroForOne ? feeGrowthGlobal1X128 : fgGlobal) - crossed.feeGrowthOutside1X128;
                    }
                    ticks[tickNext] = crossed;
                    curLiq = FixedPointMath.addDeltaSigned(curLiq, crossed.liquidityNet, zeroForOne);
                }
                curTick = zeroForOne ? tickNext - 1 : tickNext;
            } else if (curSqrt != stepStartSqrt) {
                curTick = TickMath.getTickAtSqrtRatio(curSqrt);
            }
        }

        _sqrtPriceX96 = curSqrt;
        _tick = curTick;
        liquidity = curLiq;
        if (zeroForOne) {
            feeGrowthGlobal0X128 = fgGlobal;
        } else {
            feeGrowthGlobal1X128 = fgGlobal;
        }

        if (zeroForOne == exactInput) {
            amount0 = amountSpecified - amountRemaining;
            amount1 = amountCalculated;
        } else {
            amount0 = amountCalculated;
            amount1 = amountSpecified - amountRemaining;
        }
    }

    function _settleSwap(
        bytes32 intentHash,
        uint8 payoutMode,
        bytes40 recipient,
        bytes32 claimCommitment,
        bool zeroForOne,
        int256 amount0,
        int256 amount1
    ) internal {
        if (zeroForOne) {
            if (amount1 < 0) {
                uint128 out1 = _toUint128(uint256(-amount1));
                _disburseLeg(payoutMode, token1, recipient, claimCommitment, out1);
                trackedReserve1 -= out1;
            }
            if (amount0 > 0) { _verifyVaultFunding(intentHash, uint256(amount0), 0); }
        } else {
            if (amount0 < 0) {
                uint128 out0 = _toUint128(uint256(-amount0));
                _disburseLeg(payoutMode, token0, recipient, claimCommitment, out0);
                trackedReserve0 -= out0;
            }
            if (amount1 > 0) { _verifyVaultFunding(intentHash, 0, uint256(amount1)); }
        }
        emit Swap(msg.sender, amount0, amount1, _sqrtPriceX96, liquidity, _tick);
    }

    function swap(bytes40 recipient, bool zeroForOne, int256 amountSpecified, uint256 sqrtPriceLimitX96, uint64 deadlineMs)
        external
        lock
        returns (int256 amount0, int256 amount1)
    {
        _checkDeadline(deadlineMs);
        require(recipient != bytes40(0), "V3: zero to");
        (amount0, amount1) = _executeSwap(zeroForOne, amountSpecified, sqrtPriceLimitX96);
        bytes32 ih = crypto.poseidon2(abi.encode(uint8(2), bytes32(recipient), zeroForOne, amountSpecified, sqrtPriceLimitX96));
        _settleSwap(ih, 0, recipient, bytes32(0), zeroForOne, amount0, amount1);
    }

    function swapToShieldedClaim(
        bytes32 claimCommitment,
        bool zeroForOne,
        int256 amountSpecified,
        uint256 sqrtPriceLimitX96,
        uint64 deadlineMs
    ) external lock returns (int256 amount0, int256 amount1) {
        _checkDeadline(deadlineMs);
        require(claimCommitment != bytes32(0), "V3: zero claim");
        (amount0, amount1) = _executeSwap(zeroForOne, amountSpecified, sqrtPriceLimitX96);
        bytes32 ih = crypto.poseidon2(abi.encode(uint8(3), claimCommitment, zeroForOne, amountSpecified, sqrtPriceLimitX96));
        _settleSwap(ih, 1, bytes40(0), claimCommitment, zeroForOne, amount0, amount1);
    }

    /// @notice Shorter exit V3 swap routing output via `poolDisburseToClaim` (token-level FRC-34 escrow claim or FRC-20 tag).
    function swapToTokenClaim(
        bytes32 toOrClaim,
        bool zeroForOne,
        int256 amountSpecified,
        uint256 sqrtPriceLimitX96,
        uint64 deadlineMs
    ) external lock returns (int256 amount0, int256 amount1) {
        _checkDeadline(deadlineMs);
        require(toOrClaim != bytes32(0), "V3: zero claim");
        (amount0, amount1) = _executeSwap(zeroForOne, amountSpecified, sqrtPriceLimitX96);
        bytes32 ih = crypto.poseidon2(abi.encode(uint8(4), toOrClaim, zeroForOne, amountSpecified, sqrtPriceLimitX96));
        _settleSwap(ih, 2, bytes40(0), toOrClaim, zeroForOne, amount0, amount1);
    }
}
