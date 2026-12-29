// SPDX-License-Identifier: MIT
pragma forlica ^0.8.0;

import "../interfaces/IFRC165.for";
import "../interfaces/IFRC20.for";
import "../interfaces/IWFORT.for";
import "../interfaces/IFortSwapVault.for";
import "../interfaces/IFortSwapV2.for";

/// @title FortSwapV2Router — Atomic Front-Run-Safe Uniswap V2 Router for Scoped Tags, FRC-34 Claims & WFORT
/// @notice Eliminates two-step pair funding front-running, enforces slippage and millisecond deadlines
///         (`deadlineMs`), supports distinct per-token recipients (`toA`, `toB`) and direct token-level
///         FRC-34 claims (`withdrawCreditToClaim`, `swapExactTokensToTokenClaim`, `removeLiquidityToClaims`),
///         and integrates immutable `WFORT` for native FORT wrapping/unwrapping via `FIP-115` sealed outputs.
///
///         Documented `onFRC20Received(from, amount, data)` callback layouts (from `transferAndCall`,
///         `WFORT.depositAndCall`, or `consumeScopedPermitAndCall`):
///         - `32 B`  : `abi.encode(tag32 beneficiary)` — credit `userCredit[beneficiary][token] += amount`
///         - `104 B` : `abi.encode(tag32 tokenOut, tag32 to, uint256 minOut, uint64 deadlineMs)`
///                     — single-tx atomic swap paying `to` directly (FRC-20/WFORT)
///         - `105 B` : `abi.encode(uint8 mode, tag32 tokenOut, bytes32 claim, uint256 minOut, uint64 deadlineMs)`
///                     — `mode == 1`: atomic swap to token-level FRC-34 claim (`swapToTokenClaim`, B6)
///                     — `mode == 2`: atomic swap to Vault shielded claim (`swapToShieldedClaim`, B3)
///         - `201 B` : `abi.encode(uint8(3), tag32 user, tag32 tokenB, uint256 amountBDesired, uint256 minA, uint256 minB, tag32 to, uint64 deadlineMs)`
///                     — atomic push deposit (e.g. `WFORT.depositAndCall`) + `addLiquidity` using `user`'s
///                       existing `userCredit[user][tokenB]` (unused leg remains in `userCredit`)
///         - `1439 B`: `abi.encode(uint8(4), tag32 beneficiary, uint256 minOutFORT, uint256 payoutFORT, uint64 deadlineMs, bytes sealedEnvelope)`
///                     — atomic swap `token -> WFORT` + unwrap exact `payoutFORT` into a sealed native FORT
///                       note via `IWFORT(wfort).withdraw`, crediting any `(amountOut - payoutFORT)` excess
///                       to `userCredit[beneficiary][wfort]` (works under ephemeral callers via FRC-2634 permit!).
contract FortSwapV2Router is IFRC20Receiver, IFRC165 {
    bytes4 private constant FRC20_RECEIVER_OK = bytes4(0x150b7a02);

    tag32 public factory;
    tag32 public vault;
    tag32 public wfort;

    /// Backed per-user router balances (strictly <= `IFortSwapVault(vault).poolBalance(this.address, asset)`).
    mapping(tag32 => mapping(tag32 => uint128)) public userCredit;
    /// Backed per-user LP share custody in router (eliminates scoped-tag mismatch on `removeLiquidity`).
    mapping(tag32 => mapping(tag32 => uint256)) public userLpCredit;
    /// Replay protection for single-use `depositFRC20WithTagProof` proofs.
    mapping(bytes32 => bool) public usedTagProofNullifier;
    mapping(tag32 => uint256) private trackedRouterFrc20;

    event CreditDeposited(tag32 indexed user, tag32 indexed asset, uint128 amount);
    event CreditWithdrawn(tag32 indexed user, tag32 indexed asset, tag32 indexed recipient, uint128 amount);
    event RouterSwap(tag32 indexed user, tag32 indexed pair, tag32 tokenIn, tag32 tokenOut, uint256 amountIn, uint256 amountOut);
    event RouterLiquidityAdded(tag32 indexed user, tag32 indexed pair, uint256 amount0, uint256 amount1, uint256 liquidity);
    event RouterLiquidityRemoved(tag32 indexed user, tag32 indexed pair, uint256 amount0, uint256 amount1, uint256 liquidity);

    constructor(tag32 _factory, tag32 _vault, tag32 _wfort) {
        require(_factory != tag32(0) && _vault != tag32(0) && _wfort != tag32(0), "V2Router: zero init");
        factory = _factory;
        vault = _vault;
        wfort = _wfort;
    }

    function WFORT() external view returns (tag32) {
        return wfort;
    }

    function quote(uint256 amountA, uint256 reserveA, uint256 reserveB) external pure returns (uint256) {
        require(amountA > 0, "V2Router: INSUFFICIENT_AMOUNT");
        require(reserveA > 0 && reserveB > 0, "V2Router: INSUFFICIENT_LIQUIDITY");
        return (amountA * reserveB) / reserveA;
    }

    function getAmountOut(uint256 amountIn, uint256 reserveIn, uint256 reserveOut) public pure returns (uint256) {
        require(amountIn > 0, "V2Router: INSUFFICIENT_INPUT_AMOUNT");
        require(reserveIn > 0 && reserveOut > 0, "V2Router: INSUFFICIENT_LIQUIDITY");
        uint256 amountInWithFee = amountIn * 997;
        uint256 numerator = amountInWithFee * reserveOut;
        uint256 denominator = reserveIn * 1000 + amountInWithFee;
        return numerator / denominator;
    }

    /// @notice Computes the exact `depositCommitment` expected by `ShieldedFRC34Token.shieldedDepositToEscrow`
    ///         when funding `depositFRC34Escrow(asset, amount, nonce)` as router caller `user`:
    ///         `K(K(H(router), H(router)), K(H(user), nonce))`.
    function depositCommitmentFor(tag32 user, bytes32 nonce) external view returns (bytes32 commitment) {
        require(user != tag32(0) && nonce != bytes32(0), "V2Router: zero commitment arg");
        bytes32 userBoundNonce = crypto.poseidon2Compress(crypto.poseidon2(user), nonce);
        bytes32 routerHash = crypto.poseidon2(this.address);
        return crypto.poseidon2Compress(crypto.poseidon2Compress(routerHash, routerHash), userBoundNonce);
    }

    function _ensureDeadline(uint64 deadlineMs) internal view {
        require(block.timestamp <= deadlineMs, "V2Router: EXPIRED");
    }

    function _depositRouterFrc20ToVault(tag32 token, uint128 amount) internal {
        require(IFRC20(token).approve(vault, uint256(amount)), "V2Router: approve failed");
        require(IFortSwapVault(vault).depositDirectToPool(this.address, token, amount), "V2Router: vault deposit failed");
        trackedRouterFrc20[token] = IFRC20(token).balanceOf(this.address);
    }

    function _prepareSwap(
        uint256 amountIn,
        uint256 minOut,
        tag32 tokenIn,
        tag32 tokenOut
    ) internal view returns (tag32 pair, tag32 t0, uint256 amountOut) {
        pair = IFortSwapV2Factory(factory).getPair(tokenIn, tokenOut);
        require(pair != tag32(0), "V2Router: pair not found");
        t0 = IFortSwapV2Pair(pair).token0();
        (uint128 r0, uint128 r1, ) = IFortSwapV2Pair(pair).getReserves();
        uint256 reserveIn = tokenIn == t0 ? uint256(r0) : uint256(r1);
        uint256 reserveOut = tokenIn == t0 ? uint256(r1) : uint256(r0);
        amountOut = getAmountOut(amountIn, reserveIn, reserveOut);
        require(amountOut >= minOut, "V2Router: INSUFFICIENT_OUTPUT_AMOUNT");
    }

    function _unwrapWfortAndCreditExcess(
        tag32 beneficiary,
        uint256 amountOut,
        uint256 payoutFORT,
        bytes memory sealedEnvelope
    ) internal {
        require(payoutFORT > 0 && payoutFORT <= amountOut, "V2Router: bad payoutFORT");
        require(payoutFORT <= uint256(type(uint128).max), "V2Router: payout overflow");
        bytes32 cm = IWFORT(wfort).withdraw(uint128(payoutFORT), sealedEnvelope);
        require(cm != bytes32(0), "V2Router: unwrap failed");
        if (amountOut > payoutFORT) {
            uint256 excess = amountOut - payoutFORT;
            require(excess <= uint256(type(uint128).max), "V2Router: excess overflow");
            _depositRouterFrc20ToVault(wfort, uint128(excess));
            userCredit[beneficiary][wfort] += uint128(excess);
            emit CreditDeposited(beneficiary, wfort, uint128(excess));
        } else {
            trackedRouterFrc20[wfort] = IFRC20(wfort).balanceOf(this.address);
        }
    }

    function _addLiquidityFor(
        tag32 user,
        tag32 tokenA,
        tag32 tokenB,
        uint256 amountADesired,
        uint256 amountBDesired,
        uint256 amountAMin,
        uint256 amountBMin,
        tag32 to,
        uint64 deadlineMs
    ) internal returns (uint256 amountA, uint256 amountB, uint256 liquidity) {
        _ensureDeadline(deadlineMs);
        require(user != tag32(0) && to != tag32(0), "V2Router: zero to");
        require(amountADesired > 0 && amountBDesired > 0, "V2Router: zero desired");

        tag32 pair = IFortSwapV2Factory(factory).getPair(tokenA, tokenB);
        if (pair == tag32(0)) {
            pair = IFortSwapV2Factory(factory).createPair(tokenA, tokenB);
        }

        tag32 t0 = IFortSwapV2Pair(pair).token0();
        (uint128 r0, uint128 r1, ) = IFortSwapV2Pair(pair).getReserves();
        uint256 reserveA = tokenA == t0 ? uint256(r0) : uint256(r1);
        uint256 reserveB = tokenA == t0 ? uint256(r1) : uint256(r0);

        if (reserveA == 0 && reserveB == 0) {
            amountA = amountADesired;
            amountB = amountBDesired;
        } else {
            uint256 amountBOptimal = (amountADesired * reserveB) / reserveA;
            if (amountBOptimal <= amountBDesired) {
                require(amountBOptimal >= amountBMin, "V2Router: INSUFFICIENT_B_AMOUNT");
                amountA = amountADesired;
                amountB = amountBOptimal;
            } else {
                uint256 amountAOptimal = (amountBDesired * reserveA) / reserveB;
                require(amountAOptimal <= amountADesired && amountAOptimal >= amountAMin, "V2Router: INSUFFICIENT_A_AMOUNT");
                amountA = amountAOptimal;
                amountB = amountBDesired;
            }
        }

        require(amountA <= uint256(type(uint128).max) && amountB <= uint256(type(uint128).max), "V2Router: overflow");
        require(userCredit[user][tokenA] >= uint128(amountA), "V2Router: insufficient credit A");
        require(userCredit[user][tokenB] >= uint128(amountB), "V2Router: insufficient credit B");

        userCredit[user][tokenA] -= uint128(amountA);
        userCredit[user][tokenB] -= uint128(amountB);
        require(IFortSwapVault(vault).poolTransferCredit(tokenA, pair, uint128(amountA)), "V2Router: fund A failed");
        require(IFortSwapVault(vault).poolTransferCredit(tokenB, pair, uint128(amountB)), "V2Router: fund B failed");

        liquidity = IFortSwapV2Pair(pair).mint(to);
        if (to == this.address) {
            userLpCredit[user][pair] += liquidity;
        }
        emit RouterLiquidityAdded(user, pair, amountA, amountB, liquidity);
    }

    /// @notice Atomic receiver hook for `IFRC20Push.transferAndCall`, `IWFORT.depositAndCall`,
    ///         and `IFRC2634ScopedPermit.consumeScopedPermitAndCall`. See contract header for all 5 payload layouts.
    function onFRC20Received(tag32 from, uint256 amount, bytes memory data) external returns (bytes4) {
        require(from != tag32(0), "V2Router: zero sender");
        require(amount > 0 && amount <= uint256(type(uint128).max), "V2Router: invalid amount");
        tag32 token = msg.sender;
        uint256 curBal = IFRC20(token).balanceOf(this.address);
        require(curBal >= trackedRouterFrc20[token] + amount, "V2Router: push delta mismatch");
        trackedRouterFrc20[token] = curBal;
        _depositRouterFrc20ToVault(token, uint128(amount));

        if (data.length == 32) {
            tag32 benef32 = abi.decode(data, (tag32));
            require(benef32 != tag32(0), "V2Router: zero beneficiary");
            userCredit[benef32][token] += uint128(amount);
            emit CreditDeposited(benef32, token, uint128(amount));
            return FRC20_RECEIVER_OK;
        }

        if (data.length == 104) {
            (tag32 sTokenOut, tag32 sTo, uint256 sMinOut, uint64 sDeadline) = abi.decode(
                data,
                (tag32, tag32, uint256, uint64)
            );
            _ensureDeadline(sDeadline);
            require(sTo != tag32(0), "V2Router: zero to");
            (tag32 sPair, tag32 sT0, uint256 sOut) = _prepareSwap(amount, sMinOut, token, sTokenOut);
            require(IFortSwapVault(vault).poolTransferCredit(token, sPair, uint128(amount)), "V2Router: fund pair failed");
            uint256 sOut0 = token == sT0 ? 0 : sOut;
            uint256 sOut1 = token == sT0 ? sOut : 0;
            IFortSwapV2Pair(sPair).swap(sOut0, sOut1, sTo, bytes(""));
            emit RouterSwap(from, sPair, token, sTokenOut, amount, sOut);
            return FRC20_RECEIVER_OK;
        }

        if (data.length == 105) {
            uint8 mode = uint8(data[0]);
            require(mode == 1 || mode == 2, "V2Router: invalid mode");
            (, tag32 cTokenOut, bytes32 cClaim, uint256 cMinOut, uint64 cDeadline) = abi.decode(
                data,
                (uint8, tag32, bytes32, uint256, uint64)
            );
            _ensureDeadline(cDeadline);
            require(cClaim != bytes32(0), "V2Router: zero claim");
            (tag32 cPair, tag32 cT0, uint256 cOut) = _prepareSwap(amount, cMinOut, token, cTokenOut);
            require(IFortSwapVault(vault).poolTransferCredit(token, cPair, uint128(amount)), "V2Router: fund pair failed");
            uint256 cOut0 = token == cT0 ? 0 : cOut;
            uint256 cOut1 = token == cT0 ? cOut : 0;
            bytes32 c0 = token == cT0 ? bytes32(0) : cClaim;
            bytes32 c1 = token == cT0 ? cClaim : bytes32(0);
            if (mode == 1) {
                IFortSwapV2Pair(cPair).swapToTokenClaim(cOut0, cOut1, c0, c1);
            } else {
                IFortSwapV2Pair(cPair).swapToShieldedClaim(cOut0, cOut1, c0, c1);
            }
            emit RouterSwap(from, cPair, token, cTokenOut, amount, cOut);
            return FRC20_RECEIVER_OK;
        }

        if (data.length == 201 && uint8(data[0]) == 3) {
            (
                ,
                tag32 aUser,
                tag32 aTokenB,
                uint256 aAmountBDesired,
                uint256 aMinA,
                uint256 aMinB,
                tag32 aTo,
                uint64 aDeadline
            ) = abi.decode(data, (uint8, tag32, tag32, uint256, uint256, uint256, tag32, uint64));
            require(aUser != tag32(0), "V2Router: zero user");
            userCredit[aUser][token] += uint128(amount);
            emit CreditDeposited(aUser, token, uint128(amount));
            _addLiquidityFor(aUser, token, aTokenB, amount, aAmountBDesired, aMinA, aMinB, aTo, aDeadline);
            return FRC20_RECEIVER_OK;
        }

        if (data.length == 1439 && uint8(data[0]) == 4) {
            (
                ,
                tag32 fBenef,
                uint256 fMinOutFORT,
                uint256 fPayoutFORT,
                uint64 fDeadline,
                bytes memory fEnvelope
            ) = abi.decode(data, (uint8, tag32, uint256, uint256, uint64, bytes));
            _ensureDeadline(fDeadline);
            require(fBenef != tag32(0), "V2Router: zero beneficiary");
            require(token != wfort, "V2Router: same token");
            (tag32 fPair, tag32 fT0, uint256 fOut) = _prepareSwap(amount, fMinOutFORT, token, wfort);
            require(IFortSwapVault(vault).poolTransferCredit(token, fPair, uint128(amount)), "V2Router: fund pair failed");
            uint256 fOut0 = token == fT0 ? 0 : fOut;
            uint256 fOut1 = token == fT0 ? fOut : 0;
            IFortSwapV2Pair(fPair).swap(fOut0, fOut1, this.address, bytes(""));
            _unwrapWfortAndCreditExcess(fBenef, fOut, fPayoutFORT, fEnvelope);
            emit RouterSwap(fBenef, fPair, token, wfort, amount, fOut);
            return FRC20_RECEIVER_OK;
        }

        revert("V2Router: invalid receiver data");
    }

    /// @notice Beneficiary-bound, single-use ZK-proven deposit of ANY unmodified FRC-20 token
    ///         across distinct per-contract scoped tags.
    shielded external function depositFRC20WithTagProof(
        private bytes32 spendSk,
        tag32 asset,
        bytes32 assetHash,
        bytes32 tokenOwnerTag,
        bytes32 zeroSalt,
        bytes32 routerHash,
        bytes32 beneficiaryHash,
        bytes32 depositNonce,
        bytes32 depositNf,
        uint128 amount,
        bytes memory zkProof
    ) returns (bool) {
        circuit {
            bytes32 tagCtx = poseidon2(0x46540106, assetHash, zeroSalt);
            require(poseidon2(0x46540107, spendSk, tagCtx) == tokenOwnerTag);
            require(poseidon2(0x46545201, spendSk, depositNonce) == depositNf);
            bind(routerHash);
            bind(beneficiaryHash);
            bind(amount);
        }

        require(asset != tag32(0), "V2Router: zero asset");
        require(assetHash == crypto.poseidon2(asset), "V2Router: assetHash mismatch");
        require(zeroSalt == bytes32(0), "V2Router: non-zero salt");
        require(routerHash == crypto.poseidon2(this.address), "V2Router: routerHash mismatch");
        require(beneficiaryHash == crypto.poseidon2(msg.sender), "V2Router: beneficiary mismatch");
        require(depositNonce != bytes32(0) && depositNf != bytes32(0), "V2Router: zero nonce");
        require(!usedTagProofNullifier[depositNf], "V2Router: proof already spent");
        require(amount > 0, "V2Router: zero amount");
        usedTagProofNullifier[depositNf] = true;

        uint256 beforeBal = IFRC20(asset).balanceOf(this.address);
        require(IFRC20(asset).transferFrom(tag32(tokenOwnerTag), this.address, uint256(amount)), "V2Router: transferFrom failed");
        uint256 afterBal = IFRC20(asset).balanceOf(this.address);
        require(afterBal >= beforeBal && (afterBal - beforeBal) == uint256(amount), "V2Router: delta mismatch");

        _depositRouterFrc20ToVault(asset, amount);
        userCredit[msg.sender][asset] += amount;
        emit CreditDeposited(msg.sender, asset, amount);
        return true;
    }

    /// @notice Beneficiary-bound FRC-34Escrow credit into `userCredit[msg.sender][asset]`.
    function depositFRC34Escrow(tag32 asset, uint128 amount, bytes32 depositNonce) external returns (bool) {
        require(asset != tag32(0) && amount > 0 && depositNonce != bytes32(0), "V2Router: invalid escrow deposit");
        bytes32 userBoundNonce = crypto.poseidon2Compress(crypto.poseidon2(msg.sender), depositNonce);
        require(
            IFortSwapVault(vault).depositDirectToPoolFRC34Escrow(this.address, asset, amount, userBoundNonce),
            "V2Router: vault escrow deposit failed"
        );
        userCredit[msg.sender][asset] += amount;
        emit CreditDeposited(msg.sender, asset, amount);
        return true;
    }

    /// @notice Withdraws unused router credit directly to `recipient` (FRC-20 tag or opted-in FRC-34Escrow contract).
    function withdrawCredit(tag32 asset, uint128 amount, tag32 recipient) external returns (bool) {
        require(amount > 0 && recipient != tag32(0), "V2Router: invalid withdraw");
        require(userCredit[msg.sender][asset] >= amount, "V2Router: insufficient credit");
        userCredit[msg.sender][asset] -= amount;
        require(IFortSwapVault(vault).poolDisburseDirect(asset, recipient, amount), "V2Router: disburse failed");
        emit CreditWithdrawn(msg.sender, asset, recipient, amount);
        return true;
    }

    /// @notice Shorter FRC-34 exit: withdraws unused router credit into a token-level FRC-34 escrow claim
    ///         (or direct FRC-20 transfer to `tag32(claimCommitment)` for FRC-20 assets).
    function withdrawCreditToClaim(tag32 asset, uint128 amount, bytes32 claimCommitment) external returns (bool) {
        require(amount > 0 && claimCommitment != bytes32(0), "V2Router: invalid claim withdraw");
        require(userCredit[msg.sender][asset] >= amount, "V2Router: insufficient credit");
        userCredit[msg.sender][asset] -= amount;
        require(IFortSwapVault(vault).poolDisburseToClaim(asset, claimCommitment, amount), "V2Router: claim disburse failed");
        emit CreditWithdrawn(msg.sender, asset, tag32(claimCommitment), amount);
        return true;
    }

    /// @notice Unwraps unused `WFORT` router credit directly into a sealed native FORT note.
    function withdrawCreditAsFORT(uint128 amount, bytes memory sealedEnvelope) external returns (bool) {
        require(amount > 0, "V2Router: zero withdraw");
        require(userCredit[msg.sender][wfort] >= amount, "V2Router: insufficient WFORT credit");
        userCredit[msg.sender][wfort] -= amount;
        require(IFortSwapVault(vault).poolDisburseDirect(wfort, this.address, amount), "V2Router: WFORT disburse failed");
        bytes32 cm = IWFORT(wfort).withdraw(amount, sealedEnvelope);
        require(cm != bytes32(0), "V2Router: WFORT unwrap failed");
        trackedRouterFrc20[wfort] = IFRC20(wfort).balanceOf(this.address);
        emit CreditWithdrawn(msg.sender, wfort, tag32(0), amount);
        return true;
    }

    /// @notice Atomic liquidity addition with optimal ratio, slippage bounds, and `deadlineMs` (ms).
    function addLiquidity(
        tag32 tokenA,
        tag32 tokenB,
        uint256 amountADesired,
        uint256 amountBDesired,
        uint256 amountAMin,
        uint256 amountBMin,
        tag32 to,
        uint64 deadlineMs
    ) external returns (uint256 amountA, uint256 amountB, uint256 liquidity) {
        return _addLiquidityFor(msg.sender, tokenA, tokenB, amountADesired, amountBDesired, amountAMin, amountBMin, to, deadlineMs);
    }

    /// @notice Adds liquidity to a `WFORT / token` pair from credited `userCredit[msg.sender][wfort]`
    ///         (funded via `WFORT.depositAndCall(router, myRouterTag)`) and `userCredit[msg.sender][token]`.
    ///         Custodies LP shares in `userLpCredit[msg.sender][pair]` and leaves any unused leg in `userCredit`.
    function addLiquidityFORT(
        tag32 token,
        uint256 amountFORT,
        uint256 amountToken,
        uint256 minFORT,
        uint256 minToken,
        uint64 deadlineMs
    ) external returns (uint256 a, uint256 b, uint256 lp) {
        require(token != tag32(0) && token != wfort, "V2Router: invalid FORT pair token");
        return _addLiquidityFor(msg.sender, wfort, token, amountFORT, amountToken, minFORT, minToken, this.address, deadlineMs);
    }

    function _pullLpToPair(tag32 pair, uint256 liquidity) internal {
        if (userLpCredit[msg.sender][pair] >= liquidity) {
            userLpCredit[msg.sender][pair] -= liquidity;
            require(IFRC20(pair).transfer(pair, liquidity), "V2Router: LP transfer failed");
        } else {
            require(IFRC20(pair).transferFrom(msg.sender, pair, liquidity), "V2Router: LP transferFrom failed");
        }
    }

    /// @notice Atomic liquidity removal sending tokenA to `toA` and tokenB to `toB` (FRC-20 / WFORT).
    function removeLiquidity(
        tag32 tokenA,
        tag32 tokenB,
        uint256 liquidity,
        uint256 amountAMin,
        uint256 amountBMin,
        tag32 toA,
        tag32 toB,
        uint64 deadlineMs
    ) external returns (uint256 amountA, uint256 amountB) {
        _ensureDeadline(deadlineMs);
        require(liquidity > 0, "V2Router: zero liquidity");
        require(toA != tag32(0) && toB != tag32(0), "V2Router: zero recipient");

        tag32 pair = IFortSwapV2Factory(factory).getPair(tokenA, tokenB);
        require(pair != tag32(0), "V2Router: pair not found");
        tag32 t0 = IFortSwapV2Pair(pair).token0();
        tag32 to0 = tokenA == t0 ? toA : toB;
        tag32 to1 = tokenA == t0 ? toB : toA;

        _pullLpToPair(pair, liquidity);
        (uint256 amount0, uint256 amount1) = IFortSwapV2Pair(pair).burnTo(to0, to1);
        amountA = tokenA == t0 ? amount0 : amount1;
        amountB = tokenA == t0 ? amount1 : amount0;
        require(amountA >= amountAMin, "V2Router: INSUFFICIENT_A_AMOUNT");
        require(amountB >= amountBMin, "V2Router: INSUFFICIENT_B_AMOUNT");
        emit RouterLiquidityRemoved(msg.sender, pair, amount0, amount1, liquidity);
    }

    /// @notice Shorter exit liquidity removal: pays FRC-34 legs into token escrow claims and FRC-20 legs
    ///         to direct `tag32` recipients in one transaction.
    function removeLiquidityToClaims(
        tag32 a,
        tag32 b,
        uint256 lp,
        uint256 minA,
        uint256 minB,
        bytes32 toOrClaimA,
        bytes32 toOrClaimB,
        uint64 deadlineMs
    ) external returns (uint256 amountA, uint256 amountB) {
        _ensureDeadline(deadlineMs);
        require(lp > 0, "V2Router: zero liquidity");
        require(toOrClaimA != bytes32(0) && toOrClaimB != bytes32(0), "V2Router: zero claim");

        tag32 pair = IFortSwapV2Factory(factory).getPair(a, b);
        require(pair != tag32(0), "V2Router: pair not found");
        tag32 t0 = IFortSwapV2Pair(pair).token0();
        bytes32 c0 = a == t0 ? toOrClaimA : toOrClaimB;
        bytes32 c1 = a == t0 ? toOrClaimB : toOrClaimA;

        _pullLpToPair(pair, lp);
        (uint256 amount0, uint256 amount1) = IFortSwapV2Pair(pair).burnToClaims(c0, c1);
        amountA = a == t0 ? amount0 : amount1;
        amountB = a == t0 ? amount1 : amount0;
        require(amountA >= minA, "V2Router: INSUFFICIENT_A_AMOUNT");
        require(amountB >= minB, "V2Router: INSUFFICIENT_B_AMOUNT");
        emit RouterLiquidityRemoved(msg.sender, pair, amount0, amount1, lp);
    }

    /// @notice Removes liquidity from a `WFORT / token` pair, paying `token` to `toToken` (FRC-20 tag or
    ///         FRC-34 token claim) and unwrapping exact `payoutFORT` into a sealed native FORT note while
    ///         crediting any `(amountFORT - payoutFORT)` excess into `userCredit[msg.sender][wfort]`.
    function removeLiquidityFORT(
        tag32 token,
        uint256 lp,
        uint256 minToken,
        uint256 minFORT,
        tag32 toToken,
        uint256 payoutFORT,
        bytes memory sealedEnvelope,
        uint64 deadlineMs
    ) external returns (uint256 amountToken, uint256 amountFORT) {
        _ensureDeadline(deadlineMs);
        require(token != tag32(0) && token != wfort, "V2Router: invalid FORT pair token");
        require(lp > 0 && toToken != tag32(0), "V2Router: invalid removeLiquidityFORT");

        tag32 pair = IFortSwapV2Factory(factory).getPair(token, wfort);
        require(pair != tag32(0), "V2Router: pair not found");
        tag32 t0 = IFortSwapV2Pair(pair).token0();
        bytes32 c0 = token == t0 ? bytes32(toToken) : bytes32(this.address);
        bytes32 c1 = token == t0 ? bytes32(this.address) : bytes32(toToken);

        _pullLpToPair(pair, lp);
        (uint256 amount0, uint256 amount1) = IFortSwapV2Pair(pair).burnToClaims(c0, c1);
        amountToken = token == t0 ? amount0 : amount1;
        amountFORT = token == t0 ? amount1 : amount0;
        require(amountToken >= minToken, "V2Router: INSUFFICIENT_TOKEN_AMOUNT");
        require(amountFORT >= minFORT, "V2Router: INSUFFICIENT_FORT_AMOUNT");

        _unwrapWfortAndCreditExcess(msg.sender, amountFORT, payoutFORT, sealedEnvelope);
        emit RouterLiquidityRemoved(msg.sender, pair, amount0, amount1, lp);
    }

    /// @notice Atomic front-run-safe exact-input swap with `amountOutMin` and `deadlineMs` (ms).
    function swapExactTokensForTokens(
        uint256 amountIn,
        uint256 amountOutMin,
        tag32 tokenIn,
        tag32 tokenOut,
        tag32 to,
        uint64 deadlineMs
    ) external returns (uint256 amountOut) {
        _ensureDeadline(deadlineMs);
        require(amountIn > 0 && amountIn <= uint256(type(uint128).max), "V2Router: invalid amountIn");
        require(to != tag32(0), "V2Router: zero to");

        (tag32 pair, tag32 t0, uint256 outAmt) = _prepareSwap(amountIn, amountOutMin, tokenIn, tokenOut);
        amountOut = outAmt;
        require(userCredit[msg.sender][tokenIn] >= uint128(amountIn), "V2Router: insufficient credit");
        userCredit[msg.sender][tokenIn] -= uint128(amountIn);
        require(IFortSwapVault(vault).poolTransferCredit(tokenIn, pair, uint128(amountIn)), "V2Router: fund pair failed");

        uint256 out0 = tokenIn == t0 ? 0 : amountOut;
        uint256 out1 = tokenIn == t0 ? amountOut : 0;
        IFortSwapV2Pair(pair).swap(out0, out1, to, bytes(""));
        emit RouterSwap(msg.sender, pair, tokenIn, tokenOut, amountIn, amountOut);
    }

    /// @notice Atomic exact-input swap from `tokenIn` into native FORT: swaps into `WFORT`, unwraps exact
    ///         `payoutFORT` via `IWFORT(wfort).withdraw(payoutFORT, sealedEnvelope)`, and credits any
    ///         `(amountOut - payoutFORT)` excess into `userCredit[msg.sender][wfort]`.
    function swapExactTokensForFORT(
        uint256 amountIn,
        uint256 minOutFORT,
        tag32 tokenIn,
        uint256 payoutFORT,
        bytes memory sealedEnvelope,
        uint64 deadlineMs
    ) external returns (uint256 amountOut) {
        _ensureDeadline(deadlineMs);
        require(amountIn > 0 && amountIn <= uint256(type(uint128).max), "V2Router: invalid amountIn");
        require(tokenIn != tag32(0) && tokenIn != wfort, "V2Router: invalid tokenIn");

        (tag32 pair, tag32 t0, uint256 outAmt) = _prepareSwap(amountIn, minOutFORT, tokenIn, wfort);
        amountOut = outAmt;
        require(userCredit[msg.sender][tokenIn] >= uint128(amountIn), "V2Router: insufficient credit");
        userCredit[msg.sender][tokenIn] -= uint128(amountIn);
        require(IFortSwapVault(vault).poolTransferCredit(tokenIn, pair, uint128(amountIn)), "V2Router: fund pair failed");

        uint256 out0 = tokenIn == t0 ? 0 : amountOut;
        uint256 out1 = tokenIn == t0 ? amountOut : 0;
        IFortSwapV2Pair(pair).swap(out0, out1, this.address, bytes(""));
        _unwrapWfortAndCreditExcess(msg.sender, amountOut, payoutFORT, sealedEnvelope);
        emit RouterSwap(msg.sender, pair, tokenIn, wfort, amountIn, amountOut);
    }

    /// @notice Atomic front-run-safe exact-input swap emitting output into a shielded Vault claim (B3).
    function swapExactTokensToShieldedClaim(
        uint256 amountIn,
        uint256 amountOutMin,
        tag32 tokenIn,
        tag32 tokenOut,
        bytes32 claimCommitment,
        uint64 deadlineMs
    ) external returns (uint256 amountOut) {
        _ensureDeadline(deadlineMs);
        require(amountIn > 0 && amountIn <= uint256(type(uint128).max), "V2Router: invalid amountIn");
        require(claimCommitment != bytes32(0), "V2Router: zero claim");

        (tag32 pair, tag32 t0, uint256 outAmt) = _prepareSwap(amountIn, amountOutMin, tokenIn, tokenOut);
        amountOut = outAmt;
        require(userCredit[msg.sender][tokenIn] >= uint128(amountIn), "V2Router: insufficient credit");
        userCredit[msg.sender][tokenIn] -= uint128(amountIn);
        require(IFortSwapVault(vault).poolTransferCredit(tokenIn, pair, uint128(amountIn)), "V2Router: fund pair failed");

        if (tokenIn == t0) {
            IFortSwapV2Pair(pair).swapToShieldedClaim(0, amountOut, bytes32(0), claimCommitment);
        } else {
            IFortSwapV2Pair(pair).swapToShieldedClaim(amountOut, 0, claimCommitment, bytes32(0));
        }
        emit RouterSwap(msg.sender, pair, tokenIn, tokenOut, amountIn, amountOut);
    }

    /// @notice Shorter exit swap: emits output directly into a token-level FRC-34 escrow claim
    ///         (or direct FRC-20 recipient tag) without intermediate Vault notes.
    ///         Privacy tradeoff: the token claim is linkable to the swap tx; use `swapExactTokensToShieldedClaim`
    ///         plus Vault note redemption when swap-to-exit unlinkability is required.
    function swapExactTokensToTokenClaim(
        uint256 amountIn,
        uint256 minOut,
        tag32 tokenIn,
        tag32 tokenOut,
        bytes32 claim,
        uint64 deadlineMs
    ) external returns (uint256 amountOut) {
        _ensureDeadline(deadlineMs);
        require(amountIn > 0 && amountIn <= uint256(type(uint128).max), "V2Router: invalid amountIn");
        require(claim != bytes32(0), "V2Router: zero claim");

        (tag32 pair, tag32 t0, uint256 outAmt) = _prepareSwap(amountIn, minOut, tokenIn, tokenOut);
        amountOut = outAmt;
        require(userCredit[msg.sender][tokenIn] >= uint128(amountIn), "V2Router: insufficient credit");
        userCredit[msg.sender][tokenIn] -= uint128(amountIn);
        require(IFortSwapVault(vault).poolTransferCredit(tokenIn, pair, uint128(amountIn)), "V2Router: fund pair failed");

        if (tokenIn == t0) {
            IFortSwapV2Pair(pair).swapToTokenClaim(0, amountOut, bytes32(0), claim);
        } else {
            IFortSwapV2Pair(pair).swapToTokenClaim(amountOut, 0, claim, bytes32(0));
        }
        emit RouterSwap(msg.sender, pair, tokenIn, tokenOut, amountIn, amountOut);
    }
}
