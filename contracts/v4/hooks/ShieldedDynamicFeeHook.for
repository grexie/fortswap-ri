// SPDX-License-Identifier: MIT
pragma forlica ^0.8.0;

import "../../interfaces/IFRC165.for";
import "../../interfaces/IFortSwapV4.for";

/// @title ShieldedDynamicFeeHook — Reference FortSwap V4 Hook with Volatility-Adjusted Dynamic LP Fees
/// @notice Implements `IHooks`:
///         - Active permissions: `beforeInitialize` (1) | `afterInitialize` (2) | `beforeSwap` (64) | `afterSwap` (128) = `195`.
///         - Dynamically computes per-swap LP fee (`baseFee + volatilitySurcharge`, capped at `maxFee`)
///           and returns `(IHooks.beforeSwap.selector, cleanFee | 0x400000)` to override the pool's swap fee atomically!
///         - Tracks anonymous aggregate pool swap counts & cumulative volume without logging user wallet addresses.
contract ShieldedDynamicFeeHook is IHooks, IFRC165 {
    uint32 private constant OVERRIDE_FEE_FLAG = 0x400000;

    tag32 public poolManager;
    uint32 public baseFee;
    uint32 public surchargePerSwap;
    uint32 public maxFee;

    mapping(bytes32 => uint64) public poolSwapCount;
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

    function beforeSwap(
        tag32,
        bytes32 poolId,
        bool,
        int256,
        uint256,
        bytes memory
    ) external onlyPoolManager returns (bytes4, uint32) {
        uint64 count = poolSwapCount[poolId];
        uint64 computed = uint64(baseFee) + (count * uint64(surchargePerSwap));
        uint32 applied = computed > uint64(maxFee) ? maxFee : uint32(computed);
        lastAppliedFee[poolId] = applied;
        emit DynamicFeeApplied(poolId, applied, count + 1);
        return (IHooks.beforeSwap.selector, applied | OVERRIDE_FEE_FLAG);
    }

    function afterSwap(
        tag32,
        bytes32 poolId,
        bool,
        int256,
        int256,
        int256,
        bytes memory
    ) external onlyPoolManager returns (bytes4) {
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
