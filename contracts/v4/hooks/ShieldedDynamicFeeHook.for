// SPDX-License-Identifier: MIT
pragma forlica ^0.8.0;

import "../../interfaces/IFRC165.for";
import "../../interfaces/IFortSwapV4.for";

/// @title ShieldedDynamicFeeHook — Reference FortSwap V4 Hook with Time-Decaying Dynamic LP Fees
/// @notice Implements `IHooks`:
///         - Active permissions: `beforeInitialize` (1) | `afterInitialize` (2) | `beforeSwap` (64) | `afterSwap` (128) = `195`.
///         - Fee parameters are denominated in millionths / pips (`500` = 0.05% = 5 bps, `10000` = 1.00% = 100 bps, `< 1_000_000`).
///         - Computes a bounded, time-decaying burst surcharge (`DECAY_STEP_MS = 10_000 ms` per step decay) so rapid
///           swap bursts temporarily lift fees toward `maxFee`, while idle time decays cleanly back to `baseFee`
///           (preventing permanent fee-pegging via dust swaps, `SWAP-016`).
contract ShieldedDynamicFeeHook is IHooks, IFRC165 {
    uint32 private constant OVERRIDE_FEE_FLAG = 0x400000;
    uint64 public constant DECAY_STEP_MS = 10000;
    uint256 public constant MIN_ACTIVITY_SWAP_AMOUNT = 100;

    tag32 public poolManager;
    uint32 public baseFee;
    uint32 public surchargePerSwap;
    uint32 public maxFee;

    mapping(bytes32 => uint64) public poolSwapCount;
    mapping(bytes32 => uint64) public poolActivity;
    mapping(bytes32 => uint64) public lastSwapTimestampMs;
    mapping(bytes32 => uint32) public lastAppliedFee;
    mapping(bytes32 => bool) public poolRegistered;

    event DynamicFeeApplied(bytes32 indexed poolId, uint32 appliedFee, uint64 swapCount);

    constructor(tag32 _poolManager, uint32 _baseFee, uint32 _surchargePerSwap, uint32 _maxFee) {
        require(_poolManager != tag32(0), "Hook: zero pm");
        require(_baseFee <= _maxFee && _maxFee <= 100000, "Hook: bad fee bounds");
        poolManager = _poolManager;
        baseFee = _baseFee;
        surchargePerSwap = _surchargePerSwap;
        maxFee = _maxFee;
    }

    modifier onlyPoolManager() {
        require(msg.sender == poolManager, "Hook: only PoolManager");
        _;
    }

    function getHookPermissions() external view returns (uint16) {
        // beforeInitialize (1) | afterInitialize (2) | beforeSwap (64) | afterSwap (128) = 195
        return 195;
    }

    function beforeInitialize(tag32 sender, bytes32 poolId, uint256 sqrtPriceX96)
        external
        onlyPoolManager
        returns (bytes4)
    {
        require(sqrtPriceX96 > 0 && sender != tag32(0), "Hook: bad init");
        require(!poolRegistered[poolId], "Hook: already registered");
        return IHooks.beforeInitialize.selector;
    }

    function afterInitialize(tag32 sender, bytes32 poolId, uint256 sqrtPriceX96, int32 tick)
        external
        onlyPoolManager
        returns (bytes4)
    {
        if (sender != tag32(0) && sqrtPriceX96 > 0 && tick >= -887272) {
            poolRegistered[poolId] = true;
            lastAppliedFee[poolId] = baseFee;
        }
        return IHooks.afterInitialize.selector;
    }

    function beforeAddLiquidity(tag32, bytes32, int32, int32, int128, bytes memory) external returns (bytes4) {
        revert("Hook: unused");
    }

    function afterAddLiquidity(tag32, bytes32, int32, int32, int128, int256, int256, bytes memory) external returns (bytes4) {
        revert("Hook: unused");
    }

    function beforeRemoveLiquidity(tag32, bytes32, int32, int32, int128, bytes memory) external returns (bytes4) {
        revert("Hook: unused");
    }

    function afterRemoveLiquidity(tag32, bytes32, int32, int32, int128, int256, int256, bytes memory) external returns (bytes4) {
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
        tag32,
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
        tag32,
        bytes32 poolId,
        bool,
        int256,
        int256 delta0,
        int256 delta1,
        bytes memory
    ) external onlyPoolManager returns (bytes4) {
        uint256 abs0 = delta0 < 0 ? uint256(-delta0) : uint256(delta0);
        uint256 abs1 = delta1 < 0 ? uint256(-delta1) : uint256(delta1);
        if (abs0 < MIN_ACTIVITY_SWAP_AMOUNT && abs1 < MIN_ACTIVITY_SWAP_AMOUNT) {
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

    function beforeDonate(tag32, bytes32, uint256, uint256, bytes memory) external returns (bytes4) {
        revert("Hook: unused");
    }

    function afterDonate(tag32, bytes32, uint256, uint256, bytes memory) external returns (bytes4) {
        revert("Hook: unused");
    }
}
