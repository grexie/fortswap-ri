// SPDX-License-Identifier: MIT
pragma forlica ^0.8.0;

import "../interfaces/IFRC165.for";
import "../interfaces/IFRC20.for";
import "../interfaces/IFortSwapVault.for";
import "../interfaces/IFortSwapV2.for";

/// @title FortSwapV2Router — Atomic Front-Run-Safe Uniswap V2 Router for Fortitude Scoped Tags
/// @notice Eliminates two-step pair funding front-running, enforces slippage (`amountOutMin` /
///         `amountAMin` / `amountBMin`) and millisecond deadlines (`deadlineMs`, matching Fortitude's
///         `block.timestamp` in ms), supports distinct per-token recipients (`to0`, `to1`) on
///         liquidity removal, and holds per-user backed credit balances funded via:
///         - `onFRC20Received` (single-tx push from `IFRC20Push` or `IFRC2634ScopedPermit` tokens — zero allowance),
///         - `depositFRC20WithTagProof` (beneficiary-bound, single-use ZK scoped-tag proof for any unmodified FRC-20 token), or
///         - `depositFRC34Escrow` (beneficiary-bound FRC-34 escrow receipt bound to `(router, msg.sender, depositNonce)`).
contract FortSwapV2Router is IFRC20Receiver, IFRC165 {
    bytes4 private constant FRC20_RECEIVER_OK = bytes4(0x150b7a02);

    tag32 public factory;
    tag32 public vault;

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

    constructor(tag32 _factory, tag32 _vault) {
        require(_factory != tag32(0) && _vault != tag32(0), "V2Router: zero init");
        factory = _factory;
        vault = _vault;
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

    function _ensureDeadline(uint64 deadlineMs) internal view {
        require(block.timestamp <= deadlineMs, "V2Router: EXPIRED");
    }

    /// @notice Atomic receiver hook for BOTH `IFRC20Push.transferAndCall` and `IFRC2634ScopedPermit.consumeScopedPermitAndCall`:
    ///         - `data.length == 32`: credits `userCredit[beneficiary][token] += amount` (push deposit).
    ///         - `data.length == 104`: `(tokenOut, to, amountOutMin, deadlineMs)` — executes a single-transaction
    ///           atomic swap directly into `to` (zero prior `approve()`, zero pre-deposit, zero front-running!).
    function onFRC20Received(tag32 from, uint256 amount, bytes memory data) external returns (bytes4) {
        require(from != tag32(0), "V2Router: zero sender");
        require(amount > 0 && amount <= uint256(type(uint128).max), "V2Router: invalid amount");
        require(data.length == 32 || data.length == 104, "V2Router: invalid receiver data");
        tag32 token = msg.sender;
        uint256 curBal = IFRC20(token).balanceOf(this.address);
        require(curBal >= trackedRouterFrc20[token] + amount, "V2Router: push delta mismatch");
        trackedRouterFrc20[token] = curBal;

        // Forward immediately into Vault under this router's pool credit.
        require(IFRC20(token).approve(vault, amount), "V2Router: approve failed");
        require(IFortSwapVault(vault).depositDirectToPool(this.address, token, uint128(amount)), "V2Router: vault deposit failed");
        trackedRouterFrc20[token] = IFRC20(token).balanceOf(this.address);

        if (data.length == 32) {
            tag32 beneficiary = abi.decode(data, (tag32));
            require(beneficiary != tag32(0), "V2Router: zero beneficiary");
            userCredit[beneficiary][token] += uint128(amount);
            emit CreditDeposited(beneficiary, token, uint128(amount));
            return FRC20_RECEIVER_OK;
        }

        // Single-tx atomic swap: `abi.encode(tokenOut, to, amountOutMin, deadlineMs)` (104 bytes)
        (tag32 tokenOut, tag32 to, uint256 amountOutMin, uint64 deadlineMs) = abi.decode(
            data,
            (tag32, tag32, uint256, uint64)
        );
        _ensureDeadline(deadlineMs);
        require(to != tag32(0), "V2Router: zero to");
        tag32 pair = IFortSwapV2Factory(factory).getPair(token, tokenOut);
        require(pair != tag32(0), "V2Router: pair not found");
        tag32 t0 = IFortSwapV2Pair(pair).token0();
        (uint128 r0, uint128 r1, ) = IFortSwapV2Pair(pair).getReserves();
        uint256 reserveIn = token == t0 ? uint256(r0) : uint256(r1);
        uint256 reserveOut = token == t0 ? uint256(r1) : uint256(r0);
        uint256 amountOut = getAmountOut(amount, reserveIn, reserveOut);
        require(amountOut >= amountOutMin, "V2Router: INSUFFICIENT_OUTPUT_AMOUNT");

        require(IFortSwapVault(vault).poolTransferCredit(token, pair, uint128(amount)), "V2Router: fund pair failed");
        uint256 out0 = token == t0 ? 0 : amountOut;
        uint256 out1 = token == t0 ? amountOut : 0;
        IFortSwapV2Pair(pair).swap(out0, out1, to, bytes(""));
        emit RouterSwap(from, pair, token, tokenOut, amount, amountOut);
        return FRC20_RECEIVER_OK;
    }

    /// @notice Beneficiary-bound, single-use ZK-proven deposit of ANY unmodified FRC-20 token
    ///         across distinct per-contract scoped tags.
    ///         User calls `IFRC20(asset).approve(router, amount)` on the token, then proves ownership
    ///         of `tokenOwnerTag` bound strictly to `(this.address, msg.sender, depositNonce, amount)`
    ///         with single-use replay nullifier `depositNf = poseidon2(0x46545201, spendSk, depositNonce)`.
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

        require(IFRC20(asset).approve(vault, uint256(amount)), "V2Router: approve failed");
        require(IFortSwapVault(vault).depositDirectToPool(this.address, asset, amount), "V2Router: vault deposit failed");
        trackedRouterFrc20[asset] = IFRC20(asset).balanceOf(this.address);

        userCredit[msg.sender][asset] += amount;
        emit CreditDeposited(msg.sender, asset, amount);
        return true;
    }

    /// @notice Beneficiary-bound FRC-34Escrow credit into `userCredit[msg.sender][asset]`.
    ///         Derives `userBoundNonce = poseidon2Compress(poseidon2(msg.sender), depositNonce)`
    ///         so the underlying Vault `depositCommitment` binds BOTH the router AND the user's
    ///         router tag (`msg.sender`), preventing front-running by any third party.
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

    /// @notice Withdraws unused router credit directly to `recipient` (FRC-20 tag or FRC-34Escrow contract).
    function withdrawCredit(tag32 asset, uint128 amount, tag32 recipient) external returns (bool) {
        require(amount > 0 && recipient != tag32(0), "V2Router: invalid withdraw");
        require(userCredit[msg.sender][asset] >= amount, "V2Router: insufficient credit");
        userCredit[msg.sender][asset] -= amount;
        require(IFortSwapVault(vault).poolDisburseDirect(asset, recipient, amount), "V2Router: disburse failed");
        emit CreditWithdrawn(msg.sender, asset, recipient, amount);
        return true;
    }

    /// @notice Atomic liquidity addition with optimal ratio, slippage bounds, and `deadlineMs` (ms).
    ///         Creates the pair if it does not yet exist.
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
        _ensureDeadline(deadlineMs);
        require(to != tag32(0), "V2Router: zero to");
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
        require(userCredit[msg.sender][tokenA] >= uint128(amountA), "V2Router: insufficient credit A");
        require(userCredit[msg.sender][tokenB] >= uint128(amountB), "V2Router: insufficient credit B");

        userCredit[msg.sender][tokenA] -= uint128(amountA);
        userCredit[msg.sender][tokenB] -= uint128(amountB);
        require(IFortSwapVault(vault).poolTransferCredit(tokenA, pair, uint128(amountA)), "V2Router: fund A failed");
        require(IFortSwapVault(vault).poolTransferCredit(tokenB, pair, uint128(amountB)), "V2Router: fund B failed");

        liquidity = IFortSwapV2Pair(pair).mint(to);
        if (to == this.address) {
            userLpCredit[msg.sender][pair] += liquidity;
        }
        emit RouterLiquidityAdded(msg.sender, pair, amountA, amountB, liquidity);
    }

    /// @notice Atomic liquidity removal sending tokenA to `toA` and tokenB to `toB` (supports distinct
    ///         per-token scoped wallet tags) with slippage protection and `deadlineMs` (ms).
    ///         Consumes router-custodied `userLpCredit[msg.sender][pair]` (from `addLiquidity(..., router, ...)`)
    ///         or pulls via `transferFrom(msg.sender, pair, liquidity)` for contract callers.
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

        if (userLpCredit[msg.sender][pair] >= liquidity) {
            userLpCredit[msg.sender][pair] -= liquidity;
            require(IFRC20(pair).transfer(pair, liquidity), "V2Router: LP transfer failed");
        } else {
            require(IFRC20(pair).transferFrom(msg.sender, pair, liquidity), "V2Router: LP transferFrom failed");
        }
        (uint256 amount0, uint256 amount1) = IFortSwapV2Pair(pair).burnTo(to0, to1);
        amountA = tokenA == t0 ? amount0 : amount1;
        amountB = tokenA == t0 ? amount1 : amount0;
        require(amountA >= amountAMin, "V2Router: INSUFFICIENT_A_AMOUNT");
        require(amountB >= amountBMin, "V2Router: INSUFFICIENT_B_AMOUNT");
        emit RouterLiquidityRemoved(msg.sender, pair, amount0, amount1, liquidity);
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

        tag32 pair = IFortSwapV2Factory(factory).getPair(tokenIn, tokenOut);
        require(pair != tag32(0), "V2Router: pair not found");
        tag32 t0 = IFortSwapV2Pair(pair).token0();
        (uint128 r0, uint128 r1, ) = IFortSwapV2Pair(pair).getReserves();
        uint256 reserveIn = tokenIn == t0 ? uint256(r0) : uint256(r1);
        uint256 reserveOut = tokenIn == t0 ? uint256(r1) : uint256(r0);

        amountOut = getAmountOut(amountIn, reserveIn, reserveOut);
        require(amountOut >= amountOutMin, "V2Router: INSUFFICIENT_OUTPUT_AMOUNT");

        require(userCredit[msg.sender][tokenIn] >= uint128(amountIn), "V2Router: insufficient credit");
        userCredit[msg.sender][tokenIn] -= uint128(amountIn);
        require(IFortSwapVault(vault).poolTransferCredit(tokenIn, pair, uint128(amountIn)), "V2Router: fund pair failed");

        uint256 out0 = tokenIn == t0 ? 0 : amountOut;
        uint256 out1 = tokenIn == t0 ? amountOut : 0;
        IFortSwapV2Pair(pair).swap(out0, out1, to, bytes(""));
        emit RouterSwap(msg.sender, pair, tokenIn, tokenOut, amountIn, amountOut);
    }

    /// @notice Atomic front-run-safe exact-input swap emitting output into a shielded Vault claim.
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

        tag32 pair = IFortSwapV2Factory(factory).getPair(tokenIn, tokenOut);
        require(pair != tag32(0), "V2Router: pair not found");
        tag32 t0 = IFortSwapV2Pair(pair).token0();
        (uint128 r0, uint128 r1, ) = IFortSwapV2Pair(pair).getReserves();
        uint256 reserveIn = tokenIn == t0 ? uint256(r0) : uint256(r1);
        uint256 reserveOut = tokenIn == t0 ? uint256(r1) : uint256(r0);

        amountOut = getAmountOut(amountIn, reserveIn, reserveOut);
        require(amountOut >= amountOutMin, "V2Router: INSUFFICIENT_OUTPUT_AMOUNT");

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
}
