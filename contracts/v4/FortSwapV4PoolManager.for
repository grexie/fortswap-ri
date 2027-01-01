// SPDX-License-Identifier: MIT
pragma forlica ^0.9.0;

import "../interfaces/IFRC165.for";
import "../interfaces/IFortSwapVault.for";
import "../interfaces/IFortSwapV4.for";
import "./FortSwapMathEngine.for";

/// @title FortSwapV4PoolManager — Shielded Uniswap V4 Singleton PoolManager for Any FRC-20 / WFORT / FRC-34 Pair
/// @notice Full Uniswap V4 architecture on Fortitude:
///         1. Singleton state holding ALL concentrated-liquidity pools in one contract (`poolId = sha3(PoolKey)`).
///         2. Flash Accounting (`unlock` -> `IUnlockCallback.unlockCallback` -> asserts `nonzeroDeltaCount == 0`)
///            with caller-isolated `deltas[msg.sender][currency]`, per-pool `poolBusy[poolId]` reentrancy guard,
///            post-hook state reload, and transient single-currency sync cleared before `unlock` exits.
///         3. Complete 10-point `IHooks` lifecycle with dynamic LP fee override (`DYNAMIC_FEE_FLAG = 0x800000`,
///            `OVERRIDE_FEE_FLAG = 0x400000`, fee units in millionths / pips strictly `< 1_000_000`).
///         4. Native ERC-6909 internal claims (`mintClaim` / `burnClaim`) PLUS `ShieldedAssetVault` integration
///            for ANY FRC-20, immutable `WFORT` (raw `address(0)` rejected), and FRC-34 (`takeToShieldedClaim` / `takeToTokenClaim`).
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
        address currency0;
        address currency1;
        uint32 fee;
        int32 tickSpacing;
        address hooks;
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

    address public vault;
    address public mathEngine;

    /// Flash-accounting lock & active session state (cleared to 0 before `unlock` exits for V7 slot refunds).
    uint8 private lockUnlocked;
    uint32 private nonzeroDeltaCount;
    tag40 private activeLocker;
    address private syncedCurrency;
    uint128 private syncedBalance;
    uint8 private hasSynced;
    mapping(tag40 => mapping(address => int256)) private deltas;
    mapping(bytes32 => uint8) private poolBusy;

    /// Singleton pool storage.
    mapping(bytes32 => PoolState) private pools;
    mapping(bytes32 => mapping(int32 => TickInfo)) private poolTicks;
    mapping(bytes32 => mapping(int32 => uint256)) private poolTickBitmap;
    mapping(bytes32 => mapping(bytes32 => PositionInfo)) private poolPositions;

    /// ERC-6909 internal singleton claims (zero token transfers across swaps).
    mapping(tag40 => mapping(address => uint256)) public claimBalance;

    event Initialize(bytes32 indexed poolId, address indexed currency0, address indexed currency1, uint32 fee, int32 tickSpacing, address hooks, uint256 sqrtPriceX96, int32 tick);
    event ModifyLiquidity(bytes32 indexed poolId, tag40 indexed sender, int32 tickLower, int32 tickUpper, int128 liquidityDelta, bytes32 salt);
    event Swap(bytes32 indexed poolId, tag40 indexed sender, int256 delta0, int256 delta1, uint256 sqrtPriceX96, uint128 liquidity, int32 tick, uint32 fee);
    event Donate(bytes32 indexed poolId, tag40 indexed sender, uint256 amount0, uint256 amount1);

    constructor(address _vault, address _mathEngine) {
        require(_vault != address(0), "V4: zero vault");
        require(_mathEngine != address(0), "V4: zero math");
        vault = _vault;
        mathEngine = _mathEngine;
        lockUnlocked = 0;
        nonzeroDeltaCount = 0;
    }

    function _requireUnlocked() internal view {
        require(lockUnlocked == 1, "V4: Locked");
    }

    modifier onlyWhenUnlocked() {
        _requireUnlocked();
        _;
    }

    function computePoolId(address currency0, address currency1, uint32 fee, int32 tickSpacing, address hooks)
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
        return (pools[poolId].sqrtPriceX96, pools[poolId].tick, pools[poolId].protocolFee, pools[poolId].lpFee);
    }

    function getLiquidity(bytes32 poolId) external view returns (uint128) {
        return pools[poolId].liquidity;
    }

    function getPoolCurrencies(bytes32 poolId) external view returns (address currency0, address currency1, address hooks) {
        return (pools[poolId].currency0, pools[poolId].currency1, pools[poolId].hooks);
    }

    function currencyDelta(address currency) external view returns (int256) {
        return deltas[activeLocker][currency];
    }

    function currencyDeltaOf(tag40 owner, address currency) external view returns (int256) {
        return deltas[owner][currency];
    }

    function _enterPool(bytes32 poolId) internal {
        require(poolBusy[poolId] == 0, "V4: PoolBusy");
        poolBusy[poolId] = 1;
    }

    function _exitPool(bytes32 poolId) internal {
        poolBusy[poolId] = 0;
    }

    /// @notice Updates `owner`'s isolated flash-accounting delta for `currency` and tracks `nonzeroDeltaCount`.
    ///         Positive delta means `owner` is OWED `currency` by PoolManager (`take` / `mintClaim`).
    ///         Negative delta means `owner` OWES `currency` to PoolManager (`settle` / `burnClaim`).
    function _accountDelta(tag40 owner, address currency, int256 delta) internal {
        if (delta == 0) {
            return;
        }
        int256 current = deltas[owner][currency];
        int256 next = current + delta;
        if (current == 0 && next != 0) {
            nonzeroDeltaCount += 1;
        } else if (current != 0 && next == 0) {
            nonzeroDeltaCount -= 1;
        }
        deltas[owner][currency] = next;
    }

    function _addDeltaU128(uint128 x, int128 y) internal pure returns (uint128) {
        return _addDeltaSigned(x, y, false);
    }

    function _addDeltaSigned(uint128 x, int128 y, bool negate) internal pure returns (uint128) {
        int256 dy = negate ? -int256(y) : int256(y);
        if (dy < 0) {
            uint128 sub = _toUint128(uint256(-dy));
            require(x >= sub, "V4: liq underflow");
            return x - sub;
        }
        return x + _toUint128(uint256(dy));
    }

    function _maxLiqPerTick(int32 spacing) internal pure returns (uint128) {
        int32 minT = (MIN_TICK / spacing) * spacing;
        int32 maxT = (MAX_TICK / spacing) * spacing;
        uint256 numTicks = uint256(int256((maxT - minT) / spacing)) + 1;
        return uint128(uint256(type(uint128).max) / numTicks);
    }

    function _toInt256(uint256 x) internal pure returns (int256) {
        require(x <= uint256(type(int256).max), "V4: i256 overflow");
        return int256(x);
    }

    function _toUint128(uint256 x) internal pure returns (uint128) {
        require(x <= uint256(type(uint128).max), "V4: u128 overflow");
        return uint128(x);
    }

    /// @notice Initializes a new pool inside the singleton PoolManager and invokes before/afterInitialize hooks.
    ///         `fee` is denominated in millionths (pips, strictly `< 1_000_000`) unless `DYNAMIC_FEE_FLAG` is set.
    ///         Native FORT pairs MUST use immutable `WFORT` (raw `address(0)` is rejected).
    function initialize(
        address currency0,
        address currency1,
        uint32 fee,
        int32 tickSpacing,
        address hooks,
        uint256 sqrtPriceX96
    ) external returns (bytes32 poolId, int32 tick) {
        require(currency0 != address(0) && currency1 != address(0), "V4: USE_WFORT_FOR_NATIVE");
        require(uint256(currency0) < uint256(currency1), "V4: CurrenciesOutOfOrder");
        require(tickSpacing > 0 && tickSpacing <= 32767, "V4: TickSpacing");
        bool isDynamic = (fee & DYNAMIC_FEE_FLAG) != 0;
        uint32 initialLpFee = isDynamic ? 0 : fee;
        if (!isDynamic) {
            require(fee < MAX_LP_FEE, "V4: LPFeeTooLarge");
        }

        poolId = computePoolId(currency0, currency1, fee, tickSpacing, hooks);
        require(pools[poolId].sqrtPriceX96 == 0, "V4: PoolAlreadyInitialized");

        uint16 hookFlags = 0;
        if (hooks != address(0)) {
            hookFlags = IHooks(hooks).getHookPermissions();
            if ((hookFlags & HOOK_BEFORE_INIT) != 0) {
                bytes4 selBI = IHooks(hooks).beforeInitialize(bytes40(msg.sender), poolId, sqrtPriceX96);
                require(selBI == IHooks.beforeInitialize.selector, "V4: bad beforeInit hook");
            }
        }

        require(pools[poolId].sqrtPriceX96 == 0, "V4: init");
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

        if (hooks != address(0) && (hookFlags & HOOK_AFTER_INIT) != 0) {
            bytes4 selAI = IHooks(hooks).afterInitialize(bytes40(msg.sender), poolId, sqrtPriceX96, tick);
            require(selAI == IHooks.afterInitialize.selector, "V4: bad afterInit hook");
        }

        emit Initialize(poolId, currency0, currency1, fee, tickSpacing, hooks, sqrtPriceX96, tick);
    }

    /// @notice Opens a flash-accounting session, invokes `IUnlockCallback(address(msg.sender)).unlockCallback(data)`,
    ///         clears transient sync state, and reverts atomically unless EVERY touched delta nets to exact 0.
    function unlock(bytes memory data) external returns (bytes memory result) {
        require(lockUnlocked == 0, "V4: AlreadyUnlocked");
        lockUnlocked = 1;
        activeLocker = msg.sender;
        nonzeroDeltaCount = 0;
        hasSynced = 0;
        syncedCurrency = address(0);
        syncedBalance = 0;

        result = IUnlockCallback(address(msg.sender)).unlockCallback(data);

        require(nonzeroDeltaCount == 0, "V4: CurrencyNotSettled");
        hasSynced = 0;
        syncedCurrency = address(0);
        syncedBalance = 0;
        activeLocker = tag40(0);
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

    function _updateTick(bytes32 poolId, int32 tick, int32 curTick, int128 liqDelta, uint256 fg0, uint256 fg1, int32 spacing, bool upper)
        internal
        returns (bool flipped)
    {
        TickInfo memory info = poolTicks[poolId][tick];
        uint128 beforeLiq = info.liquidityGross;
        uint128 afterLiq = _addDeltaU128(beforeLiq, liqDelta);
        require(afterLiq <= _maxLiqPerTick(spacing), "LO");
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
        // NOTE (`SWAP-003` / Astra `SWAP-001`): NEVER clear `feeGrowthOutside*` here!
        // Empty ticks are cleared strictly AFTER `_getFeeGrowthInside` settles the departing position's fees.
        poolTicks[poolId][tick] = info;
    }

    function _clearTick(bytes32 poolId, int32 tick) internal {
        poolTicks[poolId][tick] = TickInfo({
            liquidityGross: 0,
            liquidityNet: 0,
            feeGrowthOutside0X128: 0,
            feeGrowthOutside1X128: 0,
            initialized: false
        });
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

    function _computePrincipal(
        int32 curTick,
        uint256 curSqrt,
        int32 tickLower,
        int32 tickUpper,
        int128 liquidityDelta
    ) internal view returns (int256 principal0, int256 principal1, bool inRange) {
        if (liquidityDelta == 0) {
            return (0, 0, false);
        }
        uint256 sqrtLo = IFortSwapMathEngine(mathEngine).getSqrtRatioAtTick(tickLower);
        uint256 sqrtHi = IFortSwapMathEngine(mathEngine).getSqrtRatioAtTick(tickUpper);
        bool adding = liquidityDelta > 0;
        uint128 absLiq = adding ? _toUint128(uint256(int256(liquidityDelta))) : _toUint128(uint256(-int256(liquidityDelta)));
        uint256 a0 = 0;
        uint256 a1 = 0;
        if (curTick < tickLower) {
            a0 = IFortSwapMathEngine(mathEngine).getAmount0Delta(sqrtLo, sqrtHi, absLiq, adding);
        } else if (curTick < tickUpper) {
            a0 = IFortSwapMathEngine(mathEngine).getAmount0Delta(curSqrt, sqrtHi, absLiq, adding);
            a1 = IFortSwapMathEngine(mathEngine).getAmount1Delta(sqrtLo, curSqrt, absLiq, adding);
            inRange = true;
        } else {
            a1 = IFortSwapMathEngine(mathEngine).getAmount1Delta(sqrtLo, sqrtHi, absLiq, adding);
        }
        if (adding) {
            principal0 = -_toInt256(a0);
            principal1 = -_toInt256(a1);
        } else {
            principal0 = _toInt256(a0);
            principal1 = _toInt256(a1);
        }
    }

    function _updatePosFees(
        bytes32 poolId,
        tag40 owner,
        bytes32 positionSalt,
        int32 tickLower,
        int32 tickUpper,
        int128 liquidityDelta,
        uint256 inside0,
        uint256 inside1
    ) internal returns (uint256 fees0, uint256 fees1) {
        bytes32 posKey = sha3(abi.encode(bytes32(owner), positionSalt, tickLower, tickUpper));
        PositionInfo memory pos = poolPositions[poolId][posKey];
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
        _enterPool(poolId);
        require(pools[poolId].sqrtPriceX96 != 0, "V4: PoolNotInitialized");
        int32 preSpacing = pools[poolId].tickSpacing;
        require(tickLower < tickUpper && tickLower >= MIN_TICK && tickUpper <= MAX_TICK, "V4: ticks");
        require(tickLower % preSpacing == 0 && tickUpper % preSpacing == 0, "V4: spacing");

        address preHooks = pools[poolId].hooks;
        uint16 preFlags = pools[poolId].hookFlags;
        if (preHooks != address(0)) {
            if (liquidityDelta > 0 && (preFlags & HOOK_BEFORE_ADD_LIQ) != 0) {
                bytes4 sBA = IHooks(preHooks).beforeAddLiquidity(bytes40(msg.sender), poolId, tickLower, tickUpper, liquidityDelta, hookData);
                require(sBA == IHooks.beforeAddLiquidity.selector, "V4: bad beforeAddLiq");
            } else if (liquidityDelta < 0 && (preFlags & HOOK_BEFORE_REM_LIQ) != 0) {
                bytes4 sBR = IHooks(preHooks).beforeRemoveLiquidity(bytes40(msg.sender), poolId, tickLower, tickUpper, liquidityDelta, hookData);
                require(sBR == IHooks.beforeRemoveLiquidity.selector, "V4: bad beforeRemLiq");
            }
        }

        // Load fresh pool state strictly AFTER external before* hook returns (`SWAP-002`).
        PoolState memory p = pools[poolId];

        bool flippedLower = false;
        bool flippedUpper = false;
        if (liquidityDelta != 0) {
            flippedLower = _updateTick(poolId, tickLower, p.tick, liquidityDelta, p.feeGrowthGlobal0X128, p.feeGrowthGlobal1X128, p.tickSpacing, false);
            flippedUpper = _updateTick(poolId, tickUpper, p.tick, liquidityDelta, p.feeGrowthGlobal0X128, p.feeGrowthGlobal1X128, p.tickSpacing, true);
            if (flippedLower) { _flipTick(poolId, tickLower, p.tickSpacing); }
            if (flippedUpper) { _flipTick(poolId, tickUpper, p.tickSpacing); }
        }

        (uint256 inside0, uint256 inside1) = _getFeeGrowthInside(poolId, tickLower, tickUpper, p.tick, p.feeGrowthGlobal0X128, p.feeGrowthGlobal1X128);
        (uint256 fees0, uint256 fees1) = _updatePosFees(poolId, msg.sender, positionSalt, tickLower, tickUpper, liquidityDelta, inside0, inside1);

        // Clear empty boundary ticks strictly AFTER `_getFeeGrowthInside` and fee computation!
        if (liquidityDelta < 0) {
            if (flippedLower) { _clearTick(poolId, tickLower); }
            if (flippedUpper) { _clearTick(poolId, tickUpper); }
        }

        (int256 principal0, int256 principal1, bool inRange) = _computePrincipal(p.tick, p.sqrtPriceX96, tickLower, tickUpper, liquidityDelta);
        if (inRange) {
            p.liquidity = _addDeltaU128(p.liquidity, liquidityDelta);
        }

        delta0 = principal0 + _toInt256(fees0);
        delta1 = principal1 + _toInt256(fees1);
        pools[poolId].liquidity = p.liquidity;

        _accountDelta(msg.sender, p.currency0, delta0);
        _accountDelta(msg.sender, p.currency1, delta1);

        if (p.hooks != address(0)) {
            if (liquidityDelta > 0 && (p.hookFlags & HOOK_AFTER_ADD_LIQ) != 0) {
                bytes4 sAA = IHooks(p.hooks).afterAddLiquidity(bytes40(msg.sender), poolId, tickLower, tickUpper, liquidityDelta, delta0, delta1, hookData);
                require(sAA == IHooks.afterAddLiquidity.selector, "V4: bad afterAddLiq");
            } else if (liquidityDelta < 0 && (p.hookFlags & HOOK_AFTER_REM_LIQ) != 0) {
                bytes4 sAR = IHooks(p.hooks).afterRemoveLiquidity(bytes40(msg.sender), poolId, tickLower, tickUpper, liquidityDelta, delta0, delta1, hookData);
                require(sAR == IHooks.afterRemoveLiquidity.selector, "V4: bad afterRemLiq");
            }
        }

        _exitPool(poolId);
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
        _enterPool(poolId);
        require(pools[poolId].sqrtPriceX96 != 0, "V4: PoolNotInitialized");

        uint32 swapFee = pools[poolId].lpFee;
        address preHooksS = pools[poolId].hooks;
        uint16 preFlagsS = pools[poolId].hookFlags;
        uint32 preFeeS = pools[poolId].fee;
        if (preHooksS != address(0) && (preFlagsS & HOOK_BEFORE_SWAP) != 0) {
            (bytes4 selBS, uint32 feeOverride) = IHooks(preHooksS).beforeSwap(
                bytes40(msg.sender),
                poolId,
                zeroForOne,
                amountSpecified,
                sqrtPriceLimitX96,
                hookData
            );
            require(selBS == IHooks.beforeSwap.selector, "V4: bad beforeSwap");
            if ((preFeeS & DYNAMIC_FEE_FLAG) != 0 && (feeOverride & OVERRIDE_FEE_FLAG) != 0) {
                uint32 cleanFee = feeOverride & 0x3fffff;
                require(cleanFee < MAX_LP_FEE, "V4: bad dynamic fee");
                swapFee = cleanFee;
            }
        }

        // Load fresh pool state strictly AFTER `beforeSwap` hook returns (`SWAP-002`).
        PoolState memory p = pools[poolId];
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
                    curLiq = _addDeltaSigned(curLiq, crossed.liquidityNet, zeroForOne);
                }
                curTick = zeroForOne ? tickNext - 1 : tickNext;
            } else if (curSqrt != startSqrt) {
                curTick = IFortSwapMathEngine(mathEngine).getTickAtSqrtRatio(curSqrt);
            }
        }

        pools[poolId].sqrtPriceX96 = curSqrt;
        pools[poolId].tick = curTick;
        pools[poolId].liquidity = curLiq;
        if (zeroForOne) {
            pools[poolId].feeGrowthGlobal0X128 = fgGlobal;
        } else {
            pools[poolId].feeGrowthGlobal1X128 = fgGlobal;
        }

        // Caller-facing V4 deltas: negative = caller owes pool, positive = pool owes caller
        int256 specifiedDelta = amountSpecified + mathRemaining;
        if (zeroForOne == exactIn) {
            delta0 = specifiedDelta;
            delta1 = amountCalculated;
        } else {
            delta0 = amountCalculated;
            delta1 = specifiedDelta;
        }

        _accountDelta(msg.sender, p.currency0, delta0);
        _accountDelta(msg.sender, p.currency1, delta1);

        if (p.hooks != address(0) && (p.hookFlags & HOOK_AFTER_SWAP) != 0) {
            bytes4 selAS = IHooks(p.hooks).afterSwap(bytes40(msg.sender), poolId, zeroForOne, amountSpecified, delta0, delta1, hookData);
            require(selAS == IHooks.afterSwap.selector, "V4: bad afterSwap");
        }

        _exitPool(poolId);
        emit Swap(poolId, msg.sender, delta0, delta1, curSqrt, curLiq, curTick, swapFee);
    }

    /// @notice Donates currency0 and/or currency1 directly to in-range LPs of `poolId`.
    function donate(bytes32 poolId, uint256 amount0, uint256 amount1, bytes memory hookData)
        external
        onlyWhenUnlocked
        returns (int256 delta0, int256 delta1)
    {
        _enterPool(poolId);
        require(pools[poolId].sqrtPriceX96 != 0, "V4: PoolNotInitialized");
        require(pools[poolId].liquidity > 0, "V4: NoLiquidityToReceiveFees");

        address preHooksD = pools[poolId].hooks;
        uint16 preFlagsD = pools[poolId].hookFlags;
        if (preHooksD != address(0) && (preFlagsD & HOOK_BEFORE_DONATE) != 0) {
            bytes4 sBD = IHooks(preHooksD).beforeDonate(bytes40(msg.sender), poolId, amount0, amount1, hookData);
            require(sBD == IHooks.beforeDonate.selector, "V4: bad beforeDonate");
        }

        uint128 liqD = pools[poolId].liquidity;
        require(liqD > 0, "V4: NoLiq");
        if (amount0 > 0) {
            unchecked {
                pools[poolId].feeGrowthGlobal0X128 += IFortSwapMathEngine(mathEngine).mulDiv(amount0, Q128, uint256(liqD));
            }
        }
        if (amount1 > 0) {
            unchecked {
                pools[poolId].feeGrowthGlobal1X128 += IFortSwapMathEngine(mathEngine).mulDiv(amount1, Q128, uint256(liqD));
            }
        }

        delta0 = -_toInt256(amount0);
        delta1 = -_toInt256(amount1);
        _accountDelta(msg.sender, pools[poolId].currency0, delta0);
        _accountDelta(msg.sender, pools[poolId].currency1, delta1);

        address postHooksD = pools[poolId].hooks;
        if (postHooksD != address(0) && (pools[poolId].hookFlags & HOOK_AFTER_DONATE) != 0) {
            bytes4 sAD = IHooks(postHooksD).afterDonate(bytes40(msg.sender), poolId, amount0, amount1, hookData);
            require(sAD == IHooks.afterDonate.selector, "V4: bad afterDonate");
        }
        _exitPool(poolId);
        emit Donate(poolId, msg.sender, amount0, amount1);
    }

    /// @notice Snapshots PoolManager's current `ShieldedAssetVault` balance for `currency` prior to transfer + `settle`.
    function sync(address currency) external onlyWhenUnlocked {
        require(msg.sender == activeLocker, "V4: NotLocker");
        syncedCurrency = currency;
        syncedBalance = IFortSwapVault(vault).poolBalance(this.address, currency);
        hasSynced = 1;
    }

    /// @notice Credits the caller's flash-accounting delta by the exact Vault credit received since `sync(currency)`.
    function settle(address currency) external onlyWhenUnlocked returns (uint256 paid) {
        require(msg.sender == activeLocker, "V4: NotLocker");
        require(hasSynced == 1 && syncedCurrency == currency, "V4: CurrencyNotSynced");
        uint128 curBal = IFortSwapVault(vault).poolBalance(this.address, currency);
        uint128 prevBal = syncedBalance;
        require(curBal >= prevBal, "V4: balance regressed");
        paid = uint256(curBal - prevBal);
        hasSynced = 0;
        syncedCurrency = address(0);
        syncedBalance = 0;
        _accountDelta(msg.sender, currency, _toInt256(paid));
    }

    /// @notice Debits the caller's positive flash-accounting delta and disburses directly via `ShieldedAssetVault`
    ///         (for FRC-20/WFORT `tag40` or opted-in FRC-34Escrow contracts; FRC-34 user exits use `takeToTokenClaim` / `takeToShieldedClaim`).
    function take(address currency, bytes40 to, uint256 amount) external onlyWhenUnlocked {
        require(amount > 0, "V4: zero take");
        uint128 amt128 = _toUint128(amount);
        _accountDelta(msg.sender, currency, -_toInt256(amount));
        require(IFortSwapVault(vault).poolDisburseDirect(currency, to, amt128), "V4: take failed");
    }

    /// @notice Debits the caller's positive flash-accounting delta and emits a 1-to-1 unlinkable shielded claim!
    function takeToShieldedClaim(address currency, bytes32 claimCommitment, uint256 amount) external onlyWhenUnlocked {
        require(amount > 0, "V4: zero take");
        require(claimCommitment != bytes32(0), "V4: zero claim");
        uint128 amt128 = _toUint128(amount);
        _accountDelta(msg.sender, currency, -_toInt256(amount));
        require(IFortSwapVault(vault).poolEmitShieldedClaim(currency, claimCommitment, amt128), "V4: takeClaim failed");
    }

    /// @notice Debits the caller's positive flash-accounting delta and disburses via `poolDisburseToClaim`
    ///         (token-level FRC-34 `openEscrowClaim` or raw 32B FRC-20 tag).
    function takeToTokenClaim(address currency, bytes32 toOrClaim, uint256 amount) external onlyWhenUnlocked {
        require(amount > 0, "V4: zero take");
        require(toOrClaim != bytes32(0), "V4: zero claim");
        uint128 amt128 = _toUint128(amount);
        _accountDelta(msg.sender, currency, -_toInt256(amount));
        require(IFortSwapVault(vault).poolDisburseToClaim(currency, toOrClaim, amt128), "V4: takeTClaim failed");
    }

    /// @notice Mints ERC-6909 internal singleton claims instead of withdrawing tokens from PoolManager.
    function mintClaim(tag40 to, address currency, uint256 amount) external onlyWhenUnlocked {
        require(to != tag40(0) && amount > 0, "V4: bad mintClaim");
        _accountDelta(msg.sender, currency, -_toInt256(amount));
        claimBalance[to][currency] += amount;
    }

    /// @notice Burns ERC-6909 internal singleton claims to settle negative deltas with zero external token calls.
    function burnClaim(tag40 from, address currency, uint256 amount) external onlyWhenUnlocked {
        require(from == msg.sender && amount > 0, "V4: unauthorized burnClaim");
        require(claimBalance[from][currency] >= amount, "V4: insufficient claim");
        claimBalance[from][currency] -= amount;
        _accountDelta(msg.sender, currency, _toInt256(amount));
    }
}
