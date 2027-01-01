// SPDX-License-Identifier: MIT
pragma forlica ^0.9.0;

import "../../interfaces/IFRC165.for";
import "../../interfaces/IFortSwapV4.for";

/// @title ShieldedDynamicFeeHook — Reference FortSwap V4 Hook with Time-Decaying Dynamic LP Fees
/// @notice Implements `IHooks`:
///         - Active permissions: `beforeInitialize` (1) | `afterInitialize` (2) | `beforeSwap` (64) | `afterSwap` (128) = `195`.
///         - Fee parameters are denominated in millionths / pips (`500` = 0.05% = 5 bps, `10000` = 1.00% = 100 bps, `< 1_000_000`).
///         - Computes a bounded, time-decaying burst surcharge (`DECAY_STEP_MS = 10_000 ms` per step decay) so rapid
///           swap bursts temporarily lift fees toward `maxFee`, while idle time decays cleanly back to `baseFee`
///           (preventing permanent fee-pegging via dust swaps, `SWAP-016` / `SWAP-001`).
///         - Enforces a per-pool configurable decimal-aware minimum activity threshold floored by `10 bps` of
///           active pool liquidity (or `DEFAULT_MIN_ACTIVITY_SWAP_AMOUNT = 1e15` when active liquidity is zero)
///           so negligible-cost 100-wei spam swaps cannot peg `maxFee` (`SWAP-001`).
contract ShieldedDynamicFeeHook is IHooks, IFRC165 {
    uint32 private constant OVERRIDE_FEE_FLAG = 0x400000;
    uint64 public constant DECAY_STEP_MS = 10000;
    /// @notice Liquidity-proportional minimum swap size floor in basis points (10 bps = 0.10% of active liquidity).
    uint256 public constant MIN_ACTIVITY_LIQUIDITY_BPS = 10;
    /// @notice Non-dust decimal-aware default minimum swap size (`1e15` = 0.001 of an 18-decimal token)
    ///         when active pool liquidity is 0 and no explicit per-pool minimum is configured.
    uint256 public constant DEFAULT_MIN_ACTIVITY_SWAP_AMOUNT = 1000000000000000;

    tag40 public owner;
    address public poolManager;
    uint32 public baseFee;
    uint32 public surchargePerSwap;
    uint32 public maxFee;

    mapping(bytes32 => uint64) public poolSwapCount;
    mapping(bytes32 => uint64) public poolActivity;
    mapping(bytes32 => uint64) public lastSwapTimestampMs;
    mapping(bytes32 => uint32) public lastAppliedFee;
    mapping(bytes32 => bool) public poolRegistered;
    mapping(bytes32 => uint256) public poolMinActivitySwapAmount;

    event DynamicFeeApplied(bytes32 indexed poolId, uint32 appliedFee, uint64 swapCount);
    event PoolMinActivitySwapAmountSet(bytes32 indexed poolId, uint256 minAmount);

    constructor(address _poolManager, uint32 _baseFee, uint32 _surchargePerSwap, uint32 _maxFee) {
        require(_poolManager != address(0), "Hook: zero pm");
        require(_baseFee <= _maxFee && _maxFee <= 100000, "Hook: bad fee bounds");
        owner = msg.sender;
        poolManager = _poolManager;
        baseFee = _baseFee;
        surchargePerSwap = _surchargePerSwap;
        maxFee = _maxFee;
    }

    modifier onlyOwner() {
        require(msg.sender == owner, "Hook: only owner");
        _;
    }

    modifier onlyPoolManager() {
        require(address(msg.sender) == poolManager, "Hook: only PoolManager");
        _;
    }

    /// @notice Configures a per-pool decimal-aware minimum swap amount for dynamic fee activity tracking (`SWAP-001`).
    ///         Pass `0` to clear the explicit override and rely solely on the `10 bps` liquidity-proportional floor
    ///         (falling back to `DEFAULT_MIN_ACTIVITY_SWAP_AMOUNT = 1e15` when active liquidity is zero).
    function setPoolMinActivitySwapAmount(bytes32 poolId, uint256 minAmount) external onlyOwner {
        poolMinActivitySwapAmount[poolId] = minAmount;
        emit PoolMinActivitySwapAmountSet(poolId, minAmount);
    }

    /// @notice Returns the effective minimum swap amount required to bump `poolActivity` for `poolId` (`SWAP-001`).
    function effectiveMinActivitySwapAmount(bytes32 poolId) public view returns (uint256) {
        uint256 configured = poolMinActivitySwapAmount[poolId];
        uint128 liq = IFortSwapV4PoolManager(poolManager).getLiquidity(poolId);
        uint256 liqFloor = (uint256(liq) * MIN_ACTIVITY_LIQUIDITY_BPS) / 10000;
        if (configured > 0) {
            return configured > liqFloor ? configured : liqFloor;
        }
        if (liqFloor > 0) {
            return liqFloor;
        }
        return DEFAULT_MIN_ACTIVITY_SWAP_AMOUNT;
    }

    function getHookPermissions() external view returns (uint16) {
        // beforeInitialize (1) | afterInitialize (2) | beforeSwap (64) | afterSwap (128) = 195
        return 195;
    }

    function beforeInitialize(bytes40 sender, bytes32 poolId, uint256 sqrtPriceX96)
        external
        onlyPoolManager
        returns (bytes4)
    {
        require(sqrtPriceX96 > 0 && sender != bytes40(0), "Hook: bad init");
        require(!poolRegistered[poolId], "Hook: already registered");
        return IHooks.beforeInitialize.selector;
    }

    function afterInitialize(bytes40 sender, bytes32 poolId, uint256 sqrtPriceX96, int32 tick)
        external
        onlyPoolManager
        returns (bytes4)
    {
        if (sender != bytes40(0) && sqrtPriceX96 > 0 && tick >= -887272) {
            poolRegistered[poolId] = true;
            lastAppliedFee[poolId] = baseFee;
        }
        return IHooks.afterInitialize.selector;
    }

    function beforeAddLiquidity(bytes40, bytes32, int32, int32, int128, bytes memory) external returns (bytes4) {
        revert("Hook: unused");
    }

    function afterAddLiquidity(bytes40, bytes32, int32, int32, int128, int256, int256, bytes memory) external returns (bytes4) {
        revert("Hook: unused");
    }

    function beforeRemoveLiquidity(bytes40, bytes32, int32, int32, int128, bytes memory) external returns (bytes4) {
        revert("Hook: unused");
    }

    function afterRemoveLiquidity(bytes40, bytes32, int32, int32, int128, int256, int256, bytes memory) external returns (bytes4) {
        revert("Hook: unused");
    }

    function _decayedActivity(bytes32 poolId) internal view returns (uint64 act) {
        act = poolActivity[poolId];
        uint64 lastTs = lastSwapTimestampMs[poolId];
        if (act > 0 && lastTs > 0 && block.timestamp > lastTs) {
            uint64 decay = (block.timestamp - lastTs) / DECAY_STEP_MS;
            act = decay >= act ? 0 : (act - decay);
        }
    }

    function currentFee(bytes32 poolId) public view returns (uint32) {
        uint64 act = _decayedActivity(poolId);
        uint64 computed = uint64(baseFee) + (act * uint64(surchargePerSwap));
        return computed > uint64(maxFee) ? maxFee : uint32(computed);
    }

    function beforeSwap(
        bytes40,
        bytes32 poolId,
        bool,
        int256,
        uint256,
        bytes memory
    ) external onlyPoolManager returns (bytes4, uint32) {
        uint32 applied = currentFee(poolId);
        lastAppliedFee[poolId] = applied;
        emit DynamicFeeApplied(poolId, applied, poolSwapCount[poolId] + 1);
        return (IHooks.beforeSwap.selector, applied | OVERRIDE_FEE_FLAG);
    }

    function afterSwap(
        bytes40,
        bytes32 poolId,
        bool,
        int256,
        int256 delta0,
        int256 delta1,
        bytes memory
    ) external onlyPoolManager returns (bytes4) {
        uint256 abs0 = delta0 < 0 ? uint256(-delta0) : uint256(delta0);
        uint256 abs1 = delta1 < 0 ? uint256(-delta1) : uint256(delta1);
        uint256 minAmt = effectiveMinActivitySwapAmount(poolId);
        if (abs0 < minAmt && abs1 < minAmt) {
            return IHooks.afterSwap.selector;
        }
        uint64 act = poolActivity[poolId];
        uint64 lastTs = lastSwapTimestampMs[poolId];
        if (act > 0 && lastTs > 0 && block.timestamp > lastTs) {
            uint64 decay = (block.timestamp - lastTs) / DECAY_STEP_MS;
            if (decay >= act) {
                act = 0;
                lastTs = block.timestamp;
            } else {
                act -= decay;
                lastTs += decay * DECAY_STEP_MS;
            }
        } else if (act == 0) {
            lastTs = block.timestamp;
        }
        uint64 maxSteps = surchargePerSwap > 0 ? (uint64(maxFee - baseFee) / uint64(surchargePerSwap)) + 1 : 0;
        poolActivity[poolId] = act < maxSteps ? (act + 1) : maxSteps;
        lastSwapTimestampMs[poolId] = lastTs;
        poolSwapCount[poolId] += 1;
        return IHooks.afterSwap.selector;
    }

    function beforeDonate(bytes40, bytes32, uint256, uint256, bytes memory) external returns (bytes4) {
        revert("Hook: unused");
    }

    function afterDonate(bytes40, bytes32, uint256, uint256, bytes memory) external returns (bytes4) {
        revert("Hook: unused");
    }
}
