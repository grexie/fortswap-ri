// SPDX-License-Identifier: MIT
pragma forlica ^0.9.0;

import "../interfaces/IFRC165.for";
import "../interfaces/IFortSwapVault.for";
import "../interfaces/IFortSwapV4.for";

/// @title FortSwapV4Router — Shielded Uniswap V4 Unlock Callback & Multi-Hop Flash-Accounting Router
/// @notice Implements `IUnlockCallback` against `FortSwapV4PoolManager` and settles net deltas via
///         `ShieldedAssetVault` across ANY FRC-20 / FRC-34 / Native FORT pair:
///         - Single-hop shielded swap (`swapSingleShielded`)
///         - Two-hop flash-accounted shielded swap (`swapTwoHopShielded` — ZERO intermediate token transfers!)
///         - Public & FIP-114 Level 2 Shielded Concentrated Liquidity (`modifyLiquidity` / `shieldedModifyLiquidity`)
///         - Pool fee donations (`donate`)
contract FortSwapV4Router is IUnlockCallback, IFRC165 {
    uint8 private constant ACT_SWAP_SINGLE = 1;
    uint8 private constant ACT_SWAP_TWO_HOP = 2;
    uint8 private constant ACT_MOD_LIQ = 3;
    uint8 private constant ACT_DONATE = 4;

    address public poolManager;
    address public vault;
    bytes32 public genesisHash;
    bytes32 public domainSeparator;
    mapping(bytes32 => bool) public isActionNullified;

    event ShieldedV4Swap(bytes32 indexed poolId, uint256 amountIn, uint256 amountOut, bytes32 claimCommitment);
    event ShieldedV4MultiHopSwap(bytes32 indexed poolId0, bytes32 indexed poolId1, uint256 amountIn, uint256 amountOut, bytes32 claimCommitment);
    event ShieldedV4Liquidity(bytes32 indexed poolId, bytes32 indexed positionCommitment, bytes32 indexed actionNf, int128 liquidityDelta, int256 delta0, int256 delta1);

    constructor(address _poolManager, address _vault, uint64 _chainId, bytes32 _genesisHash) {
        require(_poolManager != address(0), "V4R: zero pm");
        require(_vault != address(0), "V4R: zero vault");
        require(_chainId > 0, "V4R: zero chainId");
        require(_genesisHash != bytes32(0), "V4R: zero genesisHash");
        poolManager = _poolManager;
        vault = _vault;
        genesisHash = _genesisHash;
        bytes32 baseDom = crypto.poseidon2Compress(
            crypto.poseidon2(this.address),
            crypto.poseidon2(_chainId)
        );
        domainSeparator = crypto.poseidon2Compress(baseDom, crypto.poseidon2(_genesisHash));
    }

    function _toUint128(uint256 x) internal pure returns (uint128) {
        require(x <= uint256(type(uint128).max), "V4R: u128 overflow");
        return uint128(x);
    }

    function _settleToPoolManager(address currency, uint128 amount) internal {
        if (amount == 0) {
            return;
        }
        IFortSwapV4PoolManager(poolManager).sync(currency);
        require(IFortSwapVault(vault).poolTransferCredit(currency, poolManager, amount), "V4R: credit transfer failed");
        uint256 paid = IFortSwapV4PoolManager(poolManager).settle(currency);
        require(paid == uint256(amount), "V4R: settle mismatch");
    }

    function _consumeAndSettle(address currency, bytes32 intentHash, uint128 amount) internal {
        if (amount == 0) {
            return;
        }
        require(IFortSwapVault(vault).boundPoolFunding(this.address, currency, intentHash) >= amount, "V4R: unbound");
        IFortSwapVault(vault).consumeBoundFunding(currency, intentHash, amount);
        _settleToPoolManager(currency, amount);
    }

    function _verifyPoolCurrencies(bytes32 poolId, address currency0, address currency1) internal view {
        (address pm0, address pm1, ) = IFortSwapV4PoolManager(poolManager).getPoolCurrencies(poolId);
        require(pm0 == currency0 && pm1 == currency1, "V4R: currency mismatch");
    }

    /// @notice Executes a single-hop V4 swap where input was pre-funded into this Router's Vault credit
    ///         (e.g., via `ShieldedAssetVault.shieldedFundPool`) and output is emitted as an unlinkable shielded claim.
    function swapSingleShielded(
        bytes32 poolId,
        address currencyIn,
        address currencyOut,
        bool zeroForOne,
        uint128 amountIn,
        uint128 minAmountOut,
        uint256 sqrtPriceLimitX96,
        bytes32 claimCommitment,
        bytes memory hookData,
        uint64 deadlineMs
    ) external returns (uint256 amountOut) {
        require(block.timestamp <= deadlineMs, "V4R: expired");
        require(amountIn > 0 && claimCommitment != bytes32(0), "V4R: bad args");
        bytes memory payload = abi.encode(
            uint8(1),
            poolId,
            currencyIn,
            currencyOut,
            zeroForOne,
            amountIn,
            minAmountOut,
            sqrtPriceLimitX96,
            claimCommitment,
            hookData
        );
        bytes memory res = IFortSwapV4PoolManager(poolManager).unlock(payload);
        amountOut = abi.decode(res, (uint256));
        emit ShieldedV4Swap(poolId, uint256(amountIn), amountOut, claimCommitment);
    }

    /// @notice Executes a 2-hop V4 flash-accounted swap (`currencyIn -> currencyMid -> currencyOut`)
    ///         across two pools in ONE unlock session with ZERO intermediate `currencyMid` token transfers!
    function swapTwoHopShielded(
        bytes32 poolId0,
        bool zeroForOne0,
        uint256 sqrtLimit0,
        bytes32 poolId1,
        bool zeroForOne1,
        uint256 sqrtLimit1,
        address currencyIn,
        address currencyOut,
        uint128 amountIn,
        uint128 minAmountOut,
        bytes32 claimCommitment,
        uint64 deadlineMs
    ) external returns (uint256 amountOut) {
        require(block.timestamp <= deadlineMs, "V4R: expired");
        require(amountIn > 0 && claimCommitment != bytes32(0), "V4R: bad args");
        bytes memory payload = abi.encode(
            uint8(2),
            poolId0,
            zeroForOne0,
            sqrtLimit0,
            poolId1,
            zeroForOne1,
            sqrtLimit1,
            currencyIn,
            currencyOut,
            amountIn,
            minAmountOut,
            claimCommitment
        );
        bytes memory res = IFortSwapV4PoolManager(poolManager).unlock(payload);
        amountOut = abi.decode(res, (uint256));
        emit ShieldedV4MultiHopSwap(poolId0, poolId1, uint256(amountIn), amountOut, claimCommitment);
    }

    /// @notice Public/Router-scoped liquidity modification settled via intent-bound Vault credit and shielded claims.
    function modifyLiquidity(
        bytes32 poolId,
        address currency0,
        address currency1,
        bytes32 positionSalt,
        int32 tickLower,
        int32 tickUpper,
        int128 liquidityDelta,
        bytes32 claimCommitment0,
        bytes32 claimCommitment1,
        bytes memory hookData,
        uint64 deadlineMs
    ) external returns (int256 delta0, int256 delta1) {
        require(block.timestamp <= deadlineMs, "V4R: expired");
        _verifyPoolCurrencies(poolId, currency0, currency1);
        bytes32 salt = sha3(abi.encode(bytes32(msg.sender), positionSalt));
        bytes memory payload = abi.encode(
            uint8(3),
            poolId,
            currency0,
            currency1,
            salt,
            tickLower,
            tickUpper,
            liquidityDelta,
            claimCommitment0,
            claimCommitment1,
            hookData
        );
        bytes memory res = IFortSwapV4PoolManager(poolManager).unlock(payload);
        (delta0, delta1) = abi.decode(res, (int256, int256));
    }

    /// @notice FIP-114 Level 2 Shielded V4 Liquidity Modification:
    ///         LP proves knowledge of `spendSk` opening `positionCommitment` in ZK AND cryptographically binds
    ///         `(currency0, currency1, absLiquidityDelta, isAdd, hookDataHash, amount0Bound, amount1Bound, deadlineMs)`
    ///         so relayers/front-runners can NEVER tamper with liquidity size, direction, currencies, or `hookData`.
    ///         - On add (`isAdd == true`): `amount0Bound`/`amount1Bound` (if > 0) enforce max token input caps.
    ///         - On remove (`isAdd == false`): `amount0Bound`/`amount1Bound` enforce min token output slippage guards.
    function shieldedModifyLiquidity(
        private bytes32 spendSk,
        private bytes32 positionSalt,
        private bytes32 actionNonce,
        address currency0,
        address currency1,
        bytes32 domainSep,
        bytes32 rangeHash,
        bytes32 positionCommitment,
        bytes32 actionNf,
        uint128 absLiquidityDelta,
        bool isAdd,
        bytes32 hookDataHash,
        uint128 amount0Bound,
        uint128 amount1Bound,
        uint64 deadlineMs,
        bytes32 claimCommitment0,
        bytes32 claimCommitment1,
        bytes memory rangeData,
        bytes memory hookData,
        bytes memory zkProof
    ) external shielded returns (int256 delta0, int256 delta1) {
        circuit {
            bytes32 ownerPk = poseidon2(DOM_SPEND_PK, spendSk);
            require(poseidon2(0x46545304, domainSep, ownerPk, rangeHash, positionSalt) == positionCommitment);
            require(poseidon2(0x46545302, domainSep, spendSk, positionCommitment, actionNonce) == actionNf);
            bind(currency0);
            bind(currency1);
            bind(absLiquidityDelta);
            bind(isAdd);
            bind(hookDataHash);
            bind(amount0Bound);
            bind(amount1Bound);
            bind(deadlineMs);
            bind(claimCommitment0);
            bind(claimCommitment1);
        }

        require(domainSeparator != bytes32(0) && domainSep == domainSeparator, "V4R: domain mismatch");
        require(block.timestamp <= deadlineMs, "V4R: expired");
        require(absLiquidityDelta <= uint128(type(int128).max), "V4R: liq overflow");
        require(hookDataHash == crypto.poseidon2(hookData), "V4R: hookDataHash");
        require(rangeData.length == 40 && rangeHash == crypto.poseidon2(rangeData), "V4R: rangeHash");
        (bytes32 poolId, int32 tickLower, int32 tickUpper) = abi.decode(rangeData, (bytes32, int32, int32));
        _verifyPoolCurrencies(poolId, currency0, currency1);
        require(!isActionNullified[actionNf], "V4R: nf used");
        isActionNullified[actionNf] = true;

        int128 liquidityDelta = isAdd ? int128(absLiquidityDelta) : -int128(absLiquidityDelta);
        bytes memory payload = abi.encode(
            uint8(3),
            poolId,
            currency0,
            currency1,
            positionCommitment,
            tickLower,
            tickUpper,
            liquidityDelta,
            claimCommitment0,
            claimCommitment1,
            hookData
        );
        bytes memory res = IFortSwapV4PoolManager(poolManager).unlock(payload);
        (delta0, delta1) = abi.decode(res, (int256, int256));
        if (isAdd) {
            if (amount0Bound > 0 && delta0 < 0) {
                require(uint256(-delta0) <= uint256(amount0Bound), "V4R: maxIn0");
            }
            if (amount1Bound > 0 && delta1 < 0) {
                require(uint256(-delta1) <= uint256(amount1Bound), "V4R: maxIn1");
            }
        } else {
            require(delta0 >= int256(uint256(amount0Bound)) && delta1 >= int256(uint256(amount1Bound)), "V4R: slippage");
        }
        emit ShieldedV4Liquidity(poolId, positionCommitment, actionNf, liquidityDelta, delta0, delta1);
    }

    /// @notice Donates currency0/currency1 from intent-bound Router Vault credit directly to in-range LPs of `poolId`.
    function donate(bytes32 poolId, address currency0, address currency1, uint128 amount0, uint128 amount1, bytes memory hookData, uint64 deadlineMs) external {
        require(block.timestamp <= deadlineMs, "V4R: expired");
        _verifyPoolCurrencies(poolId, currency0, currency1);
        bytes memory payload = abi.encode(uint8(4), poolId, currency0, currency1, amount0, amount1, bytes32(msg.sender), hookData);
        IFortSwapV4PoolManager(poolManager).unlock(payload);
    }

    function _cbSwapSingle(bytes memory data) internal returns (bytes memory) {
        (
            ,
            bytes32 poolId,
            address currencyIn,
            address currencyOut,
            bool zeroForOne,
            uint128 amountIn,
            uint128 minAmountOut,
            uint256 sqrtLimit,
            bytes32 claimCommitment,
            bytes memory hookData
        ) = abi.decode(data, (uint8, bytes32, address, address, bool, uint128, uint128, uint256, bytes32, bytes));

        (int256 d0, int256 d1) = IFortSwapV4PoolManager(poolManager).swap(
            poolId,
            zeroForOne,
            -int256(uint256(amountIn)),
            sqrtLimit,
            hookData
        );
        int256 inDelta = zeroForOne ? d0 : d1;
        int256 outDelta = zeroForOne ? d1 : d0;
        require(inDelta < 0 && outDelta > 0, "V4R: bad swap deltas");
        uint256 paidIn = uint256(-inDelta);
        uint256 gotOut = uint256(outDelta);
        require(gotOut >= uint256(minAmountOut), "V4R: slippage");

        bytes32 ih1 = crypto.poseidon2(
            abi.encode(uint8(1), poolId, currencyIn, currencyOut, zeroForOne, amountIn, minAmountOut, sqrtLimit, claimCommitment, crypto.poseidon2(hookData))
        );
        _consumeAndSettle(currencyIn, ih1, _toUint128(paidIn));
        IFortSwapV4PoolManager(poolManager).takeToShieldedClaim(currencyOut, claimCommitment, gotOut);
        return abi.encode(gotOut);
    }

    function _cbSwapTwoHop(bytes memory data) internal returns (bytes memory) {
        (
            ,
            bytes32 poolId0,
            bool zeroForOne0,
            uint256 sqrtLimit0,
            bytes32 poolId1,
            bool zeroForOne1,
            uint256 sqrtLimit1,
            address currencyIn2,
            address currencyOut2,
            uint128 amountIn2,
            uint128 minAmountOut2,
            bytes32 claimCommitment2
        ) = abi.decode(data, (uint8, bytes32, bool, uint256, bytes32, bool, uint256, address, address, uint128, uint128, bytes32));

        bytes memory emptyHook = hex"";
        (int256 h0d0, int256 h0d1) = IFortSwapV4PoolManager(poolManager).swap(
            poolId0,
            zeroForOne0,
            -int256(uint256(amountIn2)),
            sqrtLimit0,
            emptyHook
        );
        int256 hop0In = zeroForOne0 ? h0d0 : h0d1;
        int256 hop0Mid = zeroForOne0 ? h0d1 : h0d0;
        require(hop0In < 0 && hop0Mid > 0, "V4R: bad hop0");

        // Hop 2 consumes exact `hop0Mid` output so intermediate currency delta nets to EXACT 0!
        (int256 h1d0, int256 h1d1) = IFortSwapV4PoolManager(poolManager).swap(
            poolId1,
            zeroForOne1,
            -hop0Mid,
            sqrtLimit1,
            emptyHook
        );
        int256 hop1Out = zeroForOne1 ? h1d1 : h1d0;
        require(hop1Out > 0, "V4R: bad hop1");
        uint256 finalOut = uint256(hop1Out);
        require(finalOut >= uint256(minAmountOut2), "V4R: slippage");

        bytes32 ih2 = crypto.poseidon2(
            abi.encode(uint8(2), poolId0, zeroForOne0, sqrtLimit0, poolId1, zeroForOne1, sqrtLimit1, currencyIn2, currencyOut2, amountIn2, minAmountOut2, claimCommitment2)
        );
        _consumeAndSettle(currencyIn2, ih2, _toUint128(uint256(-hop0In)));
        IFortSwapV4PoolManager(poolManager).takeToShieldedClaim(currencyOut2, claimCommitment2, finalOut);
        return abi.encode(finalOut);
    }

    function _cbModLiq(bytes memory data) internal returns (bytes memory) {
        (
            ,
            bytes32 poolIdM,
            address cur0M,
            address cur1M,
            bytes32 saltM,
            int32 tickLowerM,
            int32 tickUpperM,
            int128 liqDeltaM,
            bytes32 claim0M,
            bytes32 claim1M,
            bytes memory hookDataM
        ) = abi.decode(data, (uint8, bytes32, address, address, bytes32, int32, int32, int128, bytes32, bytes32, bytes));

        (int256 md0, int256 md1) = IFortSwapV4PoolManager(poolManager).modifyLiquidity(
            poolIdM,
            saltM,
            tickLowerM,
            tickUpperM,
            liqDeltaM,
            hookDataM
        );
        bytes32 ih3 = crypto.poseidon2(
            abi.encode(uint8(3), poolIdM, cur0M, cur1M, saltM, tickLowerM, tickUpperM, liqDeltaM, claim0M, claim1M, crypto.poseidon2(hookDataM))
        );
        if (md0 < 0) {
            _consumeAndSettle(cur0M, ih3, _toUint128(uint256(-md0)));
        } else {
            IFortSwapVault(vault).consumeBoundFunding(cur0M, ih3, 0);
            if (md0 > 0) {
                IFortSwapV4PoolManager(poolManager).takeToShieldedClaim(cur0M, claim0M, uint256(md0));
            }
        }
        if (md1 < 0) {
            _consumeAndSettle(cur1M, ih3, _toUint128(uint256(-md1)));
        } else {
            IFortSwapVault(vault).consumeBoundFunding(cur1M, ih3, 0);
            if (md1 > 0) {
                IFortSwapV4PoolManager(poolManager).takeToShieldedClaim(cur1M, claim1M, uint256(md1));
            }
        }
        return abi.encode(md0, md1);
    }

    function _cbDonate(bytes memory data) internal returns (bytes memory) {
        (
            ,
            bytes32 poolIdD,
            address cur0D,
            address cur1D,
            uint128 amt0D,
            uint128 amt1D,
            bytes32 callerD,
            bytes memory hookDataD
        ) = abi.decode(data, (uint8, bytes32, address, address, uint128, uint128, bytes32, bytes));

        IFortSwapV4PoolManager(poolManager).donate(poolIdD, uint256(amt0D), uint256(amt1D), hookDataD);
        bytes32 ih4 = crypto.poseidon2(
            abi.encode(uint8(4), poolIdD, cur0D, cur1D, amt0D, amt1D, callerD, crypto.poseidon2(hookDataD))
        );
        _consumeAndSettle(cur0D, ih4, amt0D);
        _consumeAndSettle(cur1D, ih4, amt1D);
        return hex"";
    }

    function unlockCallback(bytes memory data) external returns (bytes memory) {
        require(address(msg.sender) == poolManager, "V4R: only PoolManager");
        require(data.length >= 1, "V4R: empty callback");
        uint8 action = uint8(data[0]);
        if (action == ACT_SWAP_SINGLE) { return _cbSwapSingle(data); }
        if (action == ACT_SWAP_TWO_HOP) { return _cbSwapTwoHop(data); }
        if (action == ACT_MOD_LIQ) { return _cbModLiq(data); }
        if (action == ACT_DONATE) { return _cbDonate(data); }
        revert("V4R: unknown action");
    }
}
