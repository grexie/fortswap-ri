// SPDX-License-Identifier: MIT
pragma forlica ^0.8.0;

import "../interfaces/IFRC165.for";
import "../interfaces/IFortSwapVault.for";
import "../interfaces/IFortSwapV4.for";
import "./FortSwapMathEngine.for";

/// @title FortSwapV4PoolManager — Shielded Uniswap V4 Singleton PoolManager for Any FRC-20 / FRC-34 Pair
/// @notice Full Uniswap V4 architecture on Fortitude:
///         1. Singleton state holding ALL concentrated-liquidity pools in one contract (`poolId = sha3(PoolKey)`).
///         2. Flash Accounting (`unlock` -> `IUnlockCallback.unlockCallback` -> asserts `nonzeroDeltaCount == 0`):
///            multi-hop swaps, liquidity adds/removes, donations, mints, and burns settle only NET deltas once!
///         3. Complete 10-point `IHooks` lifecycle with dynamic LP fee override (`DYNAMIC_FEE_FLAG = 0x800000`).
///         4. Native ERC-6909 internal claims (`mintClaim` / `burnClaim`) PLUS `ShieldedAssetVault` integration
///            for ANY FRC-20, FRC-34 (Escrow & Legacy), and Native Shielded FORT (`tag32(0)`).
contract FortSwapV4PoolManager is IFortSwapV4PoolManager, IFRC165 {
    uint256 private constant Q128 = 0x100000000000000000000000000000000;
    int32 private constant MIN_TICK = -887272;
    int32 private constant MAX_TICK = 887272;
    uint256 private constant MIN_SQRT_RATIO = 4295128739;
    uint256 private constant MAX_SQRT_RATIO = 1461446703485210103287273052203988822378723970342;
    uint32 public constant DYNAMIC_FEE_FLAG = 0x800000;
    uint32 public constant OVERRIDE_FEE_FLAG = 0x400000;
    uint32 public constant MAX_LP_FEE = 1000000;

    // Hook permission bits
    uint16 private constant HOOK_BEFORE_INIT = 1;
    uint16 private constant HOOK_AFTER_INIT = 2;
    uint16 private constant HOOK_BEFORE_ADD_LIQ = 4;
    uint16 private constant HOOK_AFTER_ADD_LIQ = 8;
    uint16 private constant HOOK_BEFORE_REM_LIQ = 16;
    uint16 private constant HOOK_AFTER_REM_LIQ = 32;
    uint16 private constant HOOK_BEFORE_SWAP = 64;
    uint16 private constant HOOK_AFTER_SWAP = 128;
    uint16 private constant HOOK_BEFORE_DONATE = 256;
    uint16 private constant HOOK_AFTER_DONATE = 512;

    struct PoolState {
        tag32 currency0;
        tag32 currency1;
        uint32 fee;
        int32 tickSpacing;
        tag32 hooks;
        uint16 hookFlags;
        uint256 sqrtPriceX96;
        int32 tick;
        uint32 protocolFee;
        uint32 lpFee;
        uint128 liquidity;
        uint256 feeGrowthGlobal0X128;
        uint256 feeGrowthGlobal1X128;
    }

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
    }

    tag32 public vault;
    tag32 public mathEngine;

    /// Flash-accounting lock & active session state (cleared to 0 before `unlock` exits for V7 slot refunds).
    uint8 private lockUnlocked;
    uint32 private nonzeroDeltaCount;
    mapping(tag32 => int256) private deltas;
    mapping(tag32 => uint128) private syncedBalances;
    mapping(tag32 => bool) private isSynced;

    /// Singleton pool storage.
    mapping(bytes32 => PoolState) private pools;
    mapping(bytes32 => mapping(int32 => TickInfo)) private poolTicks;
    mapping(bytes32 => mapping(int32 => uint256)) private poolTickBitmap;
    mapping(bytes32 => mapping(bytes32 => PositionInfo)) private poolPositions;

    /// ERC-6909 internal singleton claims (zero token transfers across swaps).
    mapping(tag32 => mapping(tag32 => uint256)) public claimBalance;

    event Initialize(bytes32 indexed poolId, tag32 indexed currency0, tag32 indexed currency1, uint32 fee, int32 tickSpacing, tag32 hooks, uint256 sqrtPriceX96, int32 tick);
    event ModifyLiquidity(bytes32 indexed poolId, tag32 indexed sender, int32 tickLower, int32 tickUpper, int128 liquidityDelta, bytes32 salt);
    event Swap(bytes32 indexed poolId, tag32 indexed sender, int256 delta0, int256 delta1, uint256 sqrtPriceX96, uint128 liquidity, int32 tick, uint32 fee);
    event Donate(bytes32 indexed poolId, tag32 indexed sender, uint256 amount0, uint256 amount1);

    constructor(tag32 _vault, tag32 _mathEngine) {
        require(_vault != tag32(0), "V4: zero vault");
        require(_mathEngine != tag32(0), "V4: zero math");
        vault = _vault;
        mathEngine = _mathEngine;
        lockUnlocked = 0;
        nonzeroDeltaCount = 0;
    }

    modifier onlyWhenUnlocked() {
        require(lockUnlocked == 1, "V4: ManagerLocked");
        _;
    }

    function computePoolId(tag32 currency0, tag32 currency1, uint32 fee, int32 tickSpacing, tag32 hooks)
        public
        pure
        returns (bytes32)
    {
        return sha3(abi.encode(currency0, currency1, fee, tickSpacing, hooks));
    }

    function getSlot0(bytes32 poolId)
        external
        view
        returns (uint256 sqrtPriceX96, int32 tick, uint32 protocolFee, uint32 lpFee)
    {
        PoolState memory p = pools[poolId];
        return (p.sqrtPriceX96, p.tick, p.protocolFee, p.lpFee);
    }

    function getLiquidity(bytes32 poolId) external view returns (uint128) {
        return pools[poolId].liquidity;
    }

    function getPoolCurrencies(bytes32 poolId) external view returns (tag32 currency0, tag32 currency1, tag32 hooks) {
        PoolState memory p = pools[poolId];
        return (p.currency0, p.currency1, p.hooks);
    }

    function currencyDelta(tag32 currency) external view returns (int256) {
        return deltas[currency];
    }

    /// @notice Updates the caller's flash-accounting delta for `currency` and tracks `nonzeroDeltaCount`.
    ///         Positive delta means the caller is OWED `currency` by PoolManager (`take` / `mintClaim`).
    ///         Negative delta means the caller OWES `currency` to PoolManager (`settle` / `burnClaim`).
    function _accountDelta(tag32 currency, int256 delta) internal {
        if (delta == 0) {
            return;
        }
        int256 current = deltas[currency];
        int256 next = current + delta;
        if (current == 0 && next != 0) {
            nonzeroDeltaCount += 1;
        } else if (current != 0 && next == 0) {
            nonzeroDeltaCount -= 1;
        }
        deltas[currency] = next;
    }

    function _addDeltaU128(uint128 x, int128 y) internal pure returns (uint128) {
        if (y < 0) {
            uint128 dy = uint128(-y);
            require(x >= dy, "V4: liq underflow");
            return x - dy;
        }
        return x + uint128(y);
    }

    function _toInt256(uint256 x) internal pure returns (int256) {
        require(x <= uint256(type(int256).max), "V4: i256 overflow");
        return int256(x);
    }

    /// @notice Initializes a new pool inside the singleton PoolManager and invokes before/afterInitialize hooks.
    function initialize(
        tag32 currency0,
        tag32 currency1,
        uint32 fee,
        int32 tickSpacing,
        tag32 hooks,
        uint256 sqrtPriceX96
    ) external returns (bytes32 poolId, int32 tick) {
        require(uint256(currency0) < uint256(currency1), "V4: CurrenciesOutOfOrder");
        require(tickSpacing > 0 && tickSpacing <= 32767, "V4: TickSpacing");
        bool isDynamic = (fee & DYNAMIC_FEE_FLAG) != 0;
        uint32 initialLpFee = isDynamic ? 0 : fee;
        if (!isDynamic) {
            require(fee <= MAX_LP_FEE, "V4: LPFeeTooLarge");
        }

        poolId = computePoolId(currency0, currency1, fee, tickSpacing, hooks);
        require(pools[poolId].sqrtPriceX96 == 0, "V4: PoolAlreadyInitialized");

        uint16 hookFlags = 0;
        if (hooks != tag32(0)) {
            hookFlags = IHooks(hooks).getHookPermissions();
            if ((hookFlags & HOOK_BEFORE_INIT) != 0) {
                bytes4 selBI = IHooks(hooks).beforeInitialize(msg.sender, poolId, sqrtPriceX96);
                require(selBI == IHooks.beforeInitialize.selector, "V4: bad beforeInit hook");
            }
        }

        tick = IFortSwapMathEngine(mathEngine).getTickAtSqrtRatio(sqrtPriceX96);
        pools[poolId] = PoolState({
            currency0: currency0,
            currency1: currency1,
            fee: fee,
            tickSpacing: tickSpacing,
            hooks: hooks,
            hookFlags: hookFlags,
            sqrtPriceX96: sqrtPriceX96,
            tick: tick,
            protocolFee: 0,
            lpFee: initialLpFee,
            liquidity: 0,
            feeGrowthGlobal0X128: 0,
            feeGrowthGlobal1X128: 0
        });

        if (hooks != tag32(0) && (hookFlags & HOOK_AFTER_INIT) != 0) {
            bytes4 selAI = IHooks(hooks).afterInitialize(msg.sender, poolId, sqrtPriceX96, tick);
            require(selAI == IHooks.afterInitialize.selector, "V4: bad afterInit hook");
        }

        emit Initialize(poolId, currency0, currency1, fee, tickSpacing, hooks, sqrtPriceX96, tick);
    }

    /// @notice Opens a flash-accounting session, invokes `IUnlockCallback(msg.sender).unlockCallback(data)`,
    ///         and reverts atomically unless EVERY touched currency delta nets to exact 0 (`nonzeroDeltaCount == 0`).
    function unlock(bytes memory data) external returns (bytes memory result) {
        require(lockUnlocked == 0, "V4: AlreadyUnlocked");
        lockUnlocked = 1;
        nonzeroDeltaCount = 0;

        result = IUnlockCallback(msg.sender).unlockCallback(data);

        require(nonzeroDeltaCount == 0, "V4: CurrencyNotSettled");
        lockUnlocked = 0;
    }

    function _compressTick(int32 tick, int32 spacing) internal pure returns (int32) {
        int32 c = tick / spacing;
        if (tick < 0 && (tick % spacing) != 0) { c -= 1; }
        return c;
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

    function _flipTick(bytes32 poolId, int32 tick, int32 spacing) internal {
        require(tick % spacing == 0, "V4: spacing");
        (int32 w, uint8 b) = _tickWordAndBit(tick / spacing);
        poolTickBitmap[poolId][w] = poolTickBitmap[poolId][w] ^ (uint256(1) << uint256(b));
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

    function _nextInitializedTick(bytes32 poolId, int32 tick, int32 spacing, bool lte)
        internal
        view
        returns (int32 next, bool initialized)
    {
        int32 compressed = _compressTick(tick, spacing);
        if (lte) {
            (int32 w, uint8 b) = _tickWordAndBit(compressed);
            uint256 mask = (uint256(1) << uint256(b)) - 1 + (uint256(1) << uint256(b));
            uint256 masked = poolTickBitmap[poolId][w] & mask;
            initialized = masked != 0;
            next = initialized
                ? (compressed - int32(uint32(b - _msb256(masked)))) * spacing
                : (compressed - int32(uint32(b))) * spacing;
        } else {
            int32 compNext = compressed + 1;
            (int32 wR, uint8 bR) = _tickWordAndBit(compNext);
            uint256 maskR = ~((uint256(1) << uint256(bR)) - 1);
            uint256 maskedR = poolTickBitmap[poolId][wR] & maskR;
            initialized = maskedR != 0;
            next = initialized
                ? (compNext + int32(uint32(_lsb256(maskedR) - bR))) * spacing
                : (compNext + int32(uint32(255 - bR))) * spacing;
        }
    }

    function _updateTick(bytes32 poolId, int32 tick, int32 curTick, int128 liqDelta, uint256 fg0, uint256 fg1, bool upper)
        internal
        returns (bool flipped)
    {
        TickInfo memory info = poolTicks[poolId][tick];
        uint128 beforeLiq = info.liquidityGross;
        uint128 afterLiq = _addDeltaU128(beforeLiq, liqDelta);
        flipped = (afterLiq == 0) != (beforeLiq == 0);
        if (beforeLiq == 0) {
            if (tick <= curTick) {
                info.feeGrowthOutside0X128 = fg0;
                info.feeGrowthOutside1X128 = fg1;
            }
            info.initialized = true;
        }
        info.liquidityGross = afterLiq;
        info.liquidityNet = upper ? (info.liquidityNet - liqDelta) : (info.liquidityNet + liqDelta);
        if (afterLiq == 0) {
            info.initialized = false;
            info.feeGrowthOutside0X128 = 0;
            info.feeGrowthOutside1X128 = 0;
        }
        poolTicks[poolId][tick] = info;
    }

    function _getFeeGrowthInside(bytes32 poolId, int32 tickLower, int32 tickUpper, int32 curTick, uint256 fg0, uint256 fg1)
        internal
        view
        returns (uint256 inside0, uint256 inside1)
    {
        TickInfo memory lo = poolTicks[poolId][tickLower];
        TickInfo memory hi = poolTicks[poolId][tickUpper];
        unchecked {
            uint256 below0 = curTick >= tickLower ? lo.feeGrowthOutside0X128 : fg0 - lo.feeGrowthOutside0X128;
            uint256 below1 = curTick >= tickLower ? lo.feeGrowthOutside1X128 : fg1 - lo.feeGrowthOutside1X128;
            uint256 above0 = curTick < tickUpper ? hi.feeGrowthOutside0X128 : fg0 - hi.feeGrowthOutside0X128;
            uint256 above1 = curTick < tickUpper ? hi.feeGrowthOutside1X128 : fg1 - hi.feeGrowthOutside1X128;
            inside0 = fg0 - below0 - above0;
            inside1 = fg1 - below1 - above1;
        }
    }

    /// @notice Adds or removes concentrated liquidity inside an unlocked flash-accounting session.
    ///         Returns caller deltas (`< 0` = caller owes PoolManager; `> 0` = PoolManager owes caller, including earned fees).
    function modifyLiquidity(
        bytes32 poolId,
        bytes32 positionSalt,
        int32 tickLower,
        int32 tickUpper,
        int128 liquidityDelta,
        bytes memory hookData
    ) external onlyWhenUnlocked returns (int256 delta0, int256 delta1) {
        PoolState memory p = pools[poolId];
        require(p.sqrtPriceX96 != 0, "V4: PoolNotInitialized");
        require(tickLower < tickUpper && tickLower >= MIN_TICK && tickUpper <= MAX_TICK, "V4: ticks");
        require(tickLower % p.tickSpacing == 0 && tickUpper % p.tickSpacing == 0, "V4: spacing");

        if (p.hooks != tag32(0)) {
            if (liquidityDelta > 0 && (p.hookFlags & HOOK_BEFORE_ADD_LIQ) != 0) {
                bytes4 sBA = IHooks(p.hooks).beforeAddLiquidity(msg.sender, poolId, tickLower, tickUpper, liquidityDelta, hookData);
                require(sBA == IHooks.beforeAddLiquidity.selector, "V4: bad beforeAddLiq");
            } else if (liquidityDelta < 0 && (p.hookFlags & HOOK_BEFORE_REM_LIQ) != 0) {
                bytes4 sBR = IHooks(p.hooks).beforeRemoveLiquidity(msg.sender, poolId, tickLower, tickUpper, liquidityDelta, hookData);
                require(sBR == IHooks.beforeRemoveLiquidity.selector, "V4: bad beforeRemLiq");
            }
        }

        if (liquidityDelta != 0) {
            if (_updateTick(poolId, tickLower, p.tick, liquidityDelta, p.feeGrowthGlobal0X128, p.feeGrowthGlobal1X128, false)) {
                _flipTick(poolId, tickLower, p.tickSpacing);
            }
            if (_updateTick(poolId, tickUpper, p.tick, liquidityDelta, p.feeGrowthGlobal0X128, p.feeGrowthGlobal1X128, true)) {
                _flipTick(poolId, tickUpper, p.tickSpacing);
            }
        }

        (uint256 inside0, uint256 inside1) = _getFeeGrowthInside(poolId, tickLower, tickUpper, p.tick, p.feeGrowthGlobal0X128, p.feeGrowthGlobal1X128);
        bytes32 posKey = sha3(abi.encode(msg.sender, positionSalt, tickLower, tickUpper));
        PositionInfo memory pos = poolPositions[poolId][posKey];

        uint256 fees0 = 0;
        uint256 fees1 = 0;
        if (pos.liquidity > 0) {
            uint256 df0;
            uint256 df1;
            unchecked {
                df0 = inside0 - pos.feeGrowthInside0LastX128;
                df1 = inside1 - pos.feeGrowthInside1LastX128;
            }
            fees0 = IFortSwapMathEngine(mathEngine).mulDiv(df0, uint256(pos.liquidity), Q128);
            fees1 = IFortSwapMathEngine(mathEngine).mulDiv(df1, uint256(pos.liquidity), Q128);
        }

        pos.liquidity = _addDeltaU128(pos.liquidity, liquidityDelta);
        pos.feeGrowthInside0LastX128 = inside0;
        pos.feeGrowthInside1LastX128 = inside1;
        poolPositions[poolId][posKey] = pos;

        int256 principal0 = 0;
        int256 principal1 = 0;
        if (liquidityDelta != 0) {
            uint256 sqrtLo = IFortSwapMathEngine(mathEngine).getSqrtRatioAtTick(tickLower);
            uint256 sqrtHi = IFortSwapMathEngine(mathEngine).getSqrtRatioAtTick(tickUpper);
            bool adding = liquidityDelta > 0;
            uint128 absLiq = adding ? uint128(liquidityDelta) : uint128(-liquidityDelta);
            uint256 a0 = 0;
            uint256 a1 = 0;
            if (p.tick < tickLower) {
                a0 = IFortSwapMathEngine(mathEngine).getAmount0Delta(sqrtLo, sqrtHi, absLiq, adding);
            } else if (p.tick < tickUpper) {
                a0 = IFortSwapMathEngine(mathEngine).getAmount0Delta(p.sqrtPriceX96, sqrtHi, absLiq, adding);
                a1 = IFortSwapMathEngine(mathEngine).getAmount1Delta(sqrtLo, p.sqrtPriceX96, absLiq, adding);
                p.liquidity = _addDeltaU128(p.liquidity, liquidityDelta);
            } else {
                a1 = IFortSwapMathEngine(mathEngine).getAmount1Delta(sqrtLo, sqrtHi, absLiq, adding);
            }
            // V4 sign convention: negative = caller owes pool; positive = pool owes caller
            if (adding) {
                principal0 = -_toInt256(a0);
                principal1 = -_toInt256(a1);
            } else {
                principal0 = _toInt256(a0);
                principal1 = _toInt256(a1);
            }
        }

        delta0 = principal0 + _toInt256(fees0);
        delta1 = principal1 + _toInt256(fees1);
        pools[poolId] = p;

        _accountDelta(p.currency0, delta0);
        _accountDelta(p.currency1, delta1);

        if (p.hooks != tag32(0)) {
            if (liquidityDelta > 0 && (p.hookFlags & HOOK_AFTER_ADD_LIQ) != 0) {
                bytes4 sAA = IHooks(p.hooks).afterAddLiquidity(msg.sender, poolId, tickLower, tickUpper, liquidityDelta, delta0, delta1, hookData);
                require(sAA == IHooks.afterAddLiquidity.selector, "V4: bad afterAddLiq");
            } else if (liquidityDelta < 0 && (p.hookFlags & HOOK_AFTER_REM_LIQ) != 0) {
                bytes4 sAR = IHooks(p.hooks).afterRemoveLiquidity(msg.sender, poolId, tickLower, tickUpper, liquidityDelta, delta0, delta1, hookData);
                require(sAR == IHooks.afterRemoveLiquidity.selector, "V4: bad afterRemLiq");
            }
        }

        emit ModifyLiquidity(poolId, msg.sender, tickLower, tickUpper, liquidityDelta, positionSalt);
    }

    /// @notice Executes a concentrated-liquidity swap inside an unlocked flash-accounting session with full
    ///         `beforeSwap` (supporting dynamic LP fee override) and `afterSwap` hook callbacks.
    ///         Uniswap V4 sign convention:
    ///         - `amountSpecified < 0`: exact input (`-amountSpecified` input tokens)
    ///         - `amountSpecified > 0`: exact output (`amountSpecified` output tokens)
    ///         - Returned `delta0`/`delta1`: negative = caller owes PoolManager; positive = PoolManager owes caller!
    function swap(
        bytes32 poolId,
        bool zeroForOne,
        int256 amountSpecified,
        uint256 sqrtPriceLimitX96,
        bytes memory hookData
    ) external onlyWhenUnlocked returns (int256 delta0, int256 delta1) {
        require(amountSpecified != 0, "V4: SwapAmountCannotBeZero");
        PoolState memory p = pools[poolId];
        require(p.sqrtPriceX96 != 0, "V4: PoolNotInitialized");

        uint32 swapFee = p.lpFee;
        if (p.hooks != tag32(0) && (p.hookFlags & HOOK_BEFORE_SWAP) != 0) {
            (bytes4 selBS, uint32 feeOverride) = IHooks(p.hooks).beforeSwap(
                msg.sender,
                poolId,
                zeroForOne,
                amountSpecified,
                sqrtPriceLimitX96,
                hookData
            );
            require(selBS == IHooks.beforeSwap.selector, "V4: bad beforeSwap");
            if ((p.fee & DYNAMIC_FEE_FLAG) != 0 && (feeOverride & OVERRIDE_FEE_FLAG) != 0) {
                uint32 cleanFee = feeOverride & 0x3fffff;
                require(cleanFee <= MAX_LP_FEE, "V4: bad dynamic fee");
                swapFee = cleanFee;
            }
        }

        uint256 curSqrt = p.sqrtPriceX96;
        int32 curTick = p.tick;
        uint128 curLiq = p.liquidity;

        if (zeroForOne) {
            require(sqrtPriceLimitX96 < curSqrt && sqrtPriceLimitX96 > MIN_SQRT_RATIO, "V4: SPL");
        } else {
            require(sqrtPriceLimitX96 > curSqrt && sqrtPriceLimitX96 < MAX_SQRT_RATIO, "V4: SPL");
        }

        // Convert V4 sign convention to SwapMath convention (exactIn => positive remaining in SwapMath)
        bool exactIn = amountSpecified < 0;
        int256 mathRemaining = -amountSpecified;
        int256 amountCalculated = 0;
        uint256 fgGlobal = zeroForOne ? p.feeGrowthGlobal0X128 : p.feeGrowthGlobal1X128;

        while (mathRemaining != 0 && curSqrt != sqrtPriceLimitX96) {
            (int32 tickNext, bool initNext) = _nextInitializedTick(poolId, curTick, p.tickSpacing, zeroForOne);
            if (tickNext < MIN_TICK) { tickNext = MIN_TICK; }
            if (tickNext > MAX_TICK) { tickNext = MAX_TICK; }
            uint256 sqrtNext = IFortSwapMathEngine(mathEngine).getSqrtRatioAtTick(tickNext);
            uint256 targetSqrt = (zeroForOne ? sqrtNext < sqrtPriceLimitX96 : sqrtNext > sqrtPriceLimitX96)
                ? sqrtPriceLimitX96
                : sqrtNext;

            uint256 startSqrt = curSqrt;
            (uint256 nextSqrt, uint256 stepIn, uint256 stepOut, uint256 feeAmt) = IFortSwapMathEngine(mathEngine).computeSwapStep(
                curSqrt,
                targetSqrt,
                curLiq,
                mathRemaining,
                swapFee
            );
            curSqrt = nextSqrt;

            if (exactIn) {
                mathRemaining -= _toInt256(stepIn + feeAmt);
                amountCalculated += _toInt256(stepOut);
            } else {
                mathRemaining += _toInt256(stepOut);
                amountCalculated -= _toInt256(stepIn + feeAmt);
            }

            if (curLiq > 0 && feeAmt > 0) {
                unchecked {
                    fgGlobal += IFortSwapMathEngine(mathEngine).mulDiv(feeAmt, Q128, uint256(curLiq));
                }
            }

            if (curSqrt == sqrtNext) {
                if (initNext) {
                    TickInfo memory crossed = poolTicks[poolId][tickNext];
                    unchecked {
                        crossed.feeGrowthOutside0X128 = (zeroForOne ? fgGlobal : p.feeGrowthGlobal0X128) - crossed.feeGrowthOutside0X128;
                        crossed.feeGrowthOutside1X128 = (zeroForOne ? p.feeGrowthGlobal1X128 : fgGlobal) - crossed.feeGrowthOutside1X128;
                    }
                    poolTicks[poolId][tickNext] = crossed;
                    curLiq = _addDeltaU128(curLiq, zeroForOne ? -crossed.liquidityNet : crossed.liquidityNet);
                }
                curTick = zeroForOne ? tickNext - 1 : tickNext;
            } else if (curSqrt != startSqrt) {
                curTick = IFortSwapMathEngine(mathEngine).getTickAtSqrtRatio(curSqrt);
            }
        }

        p.sqrtPriceX96 = curSqrt;
        p.tick = curTick;
        p.liquidity = curLiq;
        if (zeroForOne) {
            p.feeGrowthGlobal0X128 = fgGlobal;
        } else {
            p.feeGrowthGlobal1X128 = fgGlobal;
        }
        pools[poolId] = p;

        // Caller-facing V4 deltas: negative = caller owes pool, positive = pool owes caller
        int256 specifiedDelta = amountSpecified + mathRemaining;
        if (zeroForOne == exactIn) {
            delta0 = specifiedDelta;
            delta1 = amountCalculated;
        } else {
            delta0 = amountCalculated;
            delta1 = specifiedDelta;
        }

        _accountDelta(p.currency0, delta0);
        _accountDelta(p.currency1, delta1);

        if (p.hooks != tag32(0) && (p.hookFlags & HOOK_AFTER_SWAP) != 0) {
            bytes4 selAS = IHooks(p.hooks).afterSwap(msg.sender, poolId, zeroForOne, amountSpecified, delta0, delta1, hookData);
            require(selAS == IHooks.afterSwap.selector, "V4: bad afterSwap");
        }

        emit Swap(poolId, msg.sender, delta0, delta1, curSqrt, curLiq, curTick, swapFee);
    }

    /// @notice Donates currency0 and/or currency1 directly to in-range LPs of `poolId`.
    function donate(bytes32 poolId, uint256 amount0, uint256 amount1, bytes memory hookData)
        external
        onlyWhenUnlocked
        returns (int256 delta0, int256 delta1)
    {
        PoolState memory p = pools[poolId];
        require(p.sqrtPriceX96 != 0, "V4: PoolNotInitialized");
        require(p.liquidity > 0, "V4: NoLiquidityToReceiveFees");

        if (p.hooks != tag32(0) && (p.hookFlags & HOOK_BEFORE_DONATE) != 0) {
            bytes4 sBD = IHooks(p.hooks).beforeDonate(msg.sender, poolId, amount0, amount1, hookData);
            require(sBD == IHooks.beforeDonate.selector, "V4: bad beforeDonate");
        }

        if (amount0 > 0) {
            unchecked {
                p.feeGrowthGlobal0X128 += IFortSwapMathEngine(mathEngine).mulDiv(amount0, Q128, uint256(p.liquidity));
            }
        }
        if (amount1 > 0) {
            unchecked {
                p.feeGrowthGlobal1X128 += IFortSwapMathEngine(mathEngine).mulDiv(amount1, Q128, uint256(p.liquidity));
            }
        }
        pools[poolId] = p;

        delta0 = -_toInt256(amount0);
        delta1 = -_toInt256(amount1);
        _accountDelta(p.currency0, delta0);
        _accountDelta(p.currency1, delta1);

        if (p.hooks != tag32(0) && (p.hookFlags & HOOK_AFTER_DONATE) != 0) {
            bytes4 sAD = IHooks(p.hooks).afterDonate(msg.sender, poolId, amount0, amount1, hookData);
            require(sAD == IHooks.afterDonate.selector, "V4: bad afterDonate");
        }
        emit Donate(poolId, msg.sender, amount0, amount1);
    }

    /// @notice Snapshots PoolManager's current `ShieldedAssetVault` balance for `currency` prior to transfer + `settle`.
    function sync(tag32 currency) external onlyWhenUnlocked {
        syncedBalances[currency] = IFortSwapVault(vault).poolBalance(this.address, currency);
        isSynced[currency] = true;
    }

    /// @notice Credits the caller's flash-accounting delta by the exact Vault credit received since `sync(currency)`.
    function settle(tag32 currency) external onlyWhenUnlocked returns (uint256 paid) {
        require(isSynced[currency], "V4: CurrencyNotSynced");
        uint128 curBal = IFortSwapVault(vault).poolBalance(this.address, currency);
        uint128 prevBal = syncedBalances[currency];
        require(curBal >= prevBal, "V4: balance regressed");
        paid = uint256(curBal - prevBal);
        syncedBalances[currency] = 0;
        isSynced[currency] = false;
        _accountDelta(currency, _toInt256(paid));
    }

    /// @notice Debits the caller's positive flash-accounting delta and disburses directly via `ShieldedAssetVault`.
    function take(tag32 currency, tag32 to, uint256 amount) external onlyWhenUnlocked {
        require(amount > 0, "V4: zero take");
        _accountDelta(currency, -_toInt256(amount));
        require(IFortSwapVault(vault).poolDisburseDirect(currency, to, uint128(amount)), "V4: take failed");
    }

    /// @notice Debits the caller's positive flash-accounting delta and emits a 1-to-1 unlinkable shielded claim!
    function takeToShieldedClaim(tag32 currency, bytes32 claimCommitment, uint256 amount) external onlyWhenUnlocked {
        require(amount > 0, "V4: zero take");
        require(claimCommitment != bytes32(0), "V4: zero claim");
        _accountDelta(currency, -_toInt256(amount));
        require(IFortSwapVault(vault).poolEmitShieldedClaim(currency, claimCommitment, uint128(amount)), "V4: takeClaim failed");
    }

    /// @notice Mints ERC-6909 internal singleton claims instead of withdrawing tokens from PoolManager.
    function mintClaim(tag32 to, tag32 currency, uint256 amount) external onlyWhenUnlocked {
        require(to != tag32(0) && amount > 0, "V4: bad mintClaim");
        _accountDelta(currency, -_toInt256(amount));
        claimBalance[to][currency] += amount;
    }

    /// @notice Burns ERC-6909 internal singleton claims to settle negative deltas with zero external token calls.
    function burnClaim(tag32 from, tag32 currency, uint256 amount) external onlyWhenUnlocked {
        require(from == msg.sender && amount > 0, "V4: unauthorized burnClaim");
        require(claimBalance[from][currency] >= amount, "V4: insufficient claim");
        claimBalance[from][currency] -= amount;
        _accountDelta(currency, _toInt256(amount));
    }
}
