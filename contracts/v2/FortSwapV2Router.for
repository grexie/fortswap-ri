// SPDX-License-Identifier: MIT
pragma forlica ^0.9.0;

import "../interfaces/IFRC165.for";
import "../interfaces/IFRC20.for";
import "../interfaces/IFRC2634ScopedPermit.for";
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
///         - `40 B`  : `abi.encode(tag40 beneficiary)` — credit `userCredit[beneficiary][token] += amount`
///                     (or `userLpCredit[beneficiary][pair] += amount` when pushed from a factory V2 pair!).
///                     Use this followed by `addLiquidity` / `addLiquidityFORT` by `msg.sender == beneficiary`.
///         - `112 B` : `abi.encode(address tokenOut, bytes40 to, uint256 minOut, uint64 deadlineMs)`
///                     — single-tx atomic swap paying `to` directly (FRC-20/WFORT `tag40`, checksum-verified by `tokenOut`)
///         - `105 B` : `abi.encode(uint8 mode, address tokenOut, bytes32 claim, uint256 minOut, uint64 deadlineMs)`
///                     — `mode == 1`: atomic swap to token-level FRC-34 claim (`swapToTokenClaim`, B6)
///                     — `mode == 2`: atomic swap to Vault shielded claim (`swapToShieldedClaim`, B3)
///         - `1920 B`: `abi.encode(uint8 mode, bytes32 benefOrExcessClaim, uint256 minOutFORT, uint256 payoutFORT, uint64 deadlineMs, bytes sealedEnvelope)`
///                     — `mode == 4`: atomic swap `token -> WFORT` + unwrap exact `payoutFORT` into a sealed native
///                       FORT note; credits excess `(amountOut - payoutFORT)` to `userCredit[tag40.forSelf(persistentBeneficiary)][wfort]`
///                       (pass `bytes32(0)` to enforce exact `amountOut == payoutFORT` with zero excess!).
///                     — `mode == 5`: same atomic swap + unwrap, but emits any excess `WFORT` into an unlinkable
///                       Vault shielded claim (`excessClaim`) — 100% safe for ephemeral callers!
///         NOTE: Unauthenticated Mode 3 (`201 B`) was removed permanently (`SWAP-001` / `R4-2`).
contract FortSwapV2Router is IFRC20Receiver, IFRC165 {
    bytes4 private constant FRC20_RECEIVER_OK = bytes4(0x150b7a02);

    address public factory;
    address public vault;
    address public wfort;
    bytes32 public domainSeparator;
    uint8 private _unlocked;

    /// Backed per-user router balances (strictly <= `IFortSwapVault(vault).poolBalance(this.address, asset)`).
    mapping(tag40 => mapping(address => uint128)) public userCredit;
    /// Backed per-user LP share custody in router (eliminates scoped-tag mismatch on `removeLiquidity`).
    mapping(tag40 => mapping(address => uint256)) public userLpCredit;
    /// Replay protection for single-use `depositFRC20WithTagProof` proofs.
    mapping(bytes32 => bool) public usedTagProofNullifier;
    mapping(address => uint256) private trackedRouterFrc20;

    event CreditDeposited(tag40 indexed user, address indexed asset, uint128 amount);
    event CreditWithdrawn(tag40 indexed user, address indexed asset, bytes40 indexed recipient, uint128 amount);
    event RouterSwap(bytes40 indexed user, address indexed pair, address tokenIn, address tokenOut, uint256 amountIn, uint256 amountOut);
    event RouterLiquidityAdded(tag40 indexed user, address indexed pair, uint256 amount0, uint256 amount1, uint256 liquidity);
    event RouterLiquidityRemoved(tag40 indexed user, address indexed pair, uint256 amount0, uint256 amount1, uint256 liquidity);

    constructor(address _factory, address _vault, address _wfort) {
        require(_factory != address(0) && _vault != address(0) && _wfort != address(0), "V2Router: zero init");
        factory = _factory;
        vault = _vault;
        wfort = _wfort;
        _unlocked = 1;
        uint64 cid = IFortSwapV2Factory(_factory).chainId();
        bytes32 ghash = IFRC2634ScopedPermit(_wfort).genesisHash();
        require(cid > 0 && ghash != bytes32(0), "V2Router: bad chain/genesis");
        bytes32 baseDom = crypto.poseidon2Compress(
            crypto.poseidon2(this.address),
            crypto.poseidon2(cid)
        );
        domainSeparator = crypto.poseidon2Compress(baseDom, crypto.poseidon2(ghash));
    }

    function _enter() internal {
        require(_unlocked == 1, "V2Router: reentrant");
        _unlocked = 0;
    }

    function _exit() internal {
        _unlocked = 1;
    }

    modifier nonReentrant() {
        _enter();
        _;
        _exit();
    }

    function _mulDivU128Denom(uint256 a, uint256 b, uint256 d) internal pure returns (uint256) {
        uint256 q = a / d;
        uint256 r = a % d;
        require(q <= type(uint256).max / b && r <= type(uint256).max / b, "V2Router: overflow");
        uint256 qb = q * b;
        uint256 rbDivD = (r * b) / d;
        require(qb <= type(uint256).max - rbDivD, "V2Router: overflow");
        return qb + rbDivD;
    }

    function WFORT() external view returns (address) {
        return wfort;
    }

    function quote(uint256 amountA, uint256 reserveA, uint256 reserveB) external pure returns (uint256) {
        require(amountA > 0, "V2Router: INSUFFICIENT_AMOUNT");
        require(reserveA > 0 && reserveB > 0, "V2Router: INSUFFICIENT_LIQUIDITY");
        return _mulDivU128Denom(amountA, reserveB, reserveA);
    }

    function getAmountOut(uint256 amountIn, uint256 reserveIn, uint256 reserveOut) public pure returns (uint256) {
        require(amountIn > 0, "V2Router: INSUFFICIENT_INPUT_AMOUNT");
        require(reserveIn > 0 && reserveOut > 0, "V2Router: INSUFFICIENT_LIQUIDITY");
        require(amountIn <= type(uint256).max / 997 && reserveIn <= type(uint256).max / 1000, "V2Router: overflow");
        uint256 amountInWithFee = amountIn * 997;
        uint256 r1000 = reserveIn * 1000;
        require(r1000 <= type(uint256).max - amountInWithFee, "V2Router: overflow");
        uint256 denominator = r1000 + amountInWithFee;
        if (
            amountIn <= uint256(type(uint128).max)
                && reserveIn <= uint256(type(uint128).max)
                && reserveOut <= uint256(type(uint128).max)
        ) {
            uint256 ab = amountIn * reserveOut;
            return (ab / denominator) * 997 + ((ab % denominator) * 997) / denominator;
        }
        return _mulDivU128Denom(amountInWithFee, reserveOut, denominator);
    }

    /// @notice Computes the exact `depositCommitment` expected by `ShieldedFRC34Token.shieldedDepositToEscrow`
    ///         when funding `depositFRC34Escrow(asset, amount, nonce)` as router caller `user`:
    ///         `K(K(H(router), H(router)), K(H(bytes32(user)), nonce))`.
    function depositCommitmentFor(tag40 user, bytes32 nonce) external view returns (bytes32 commitment) {
        require(user != tag40(0) && nonce != bytes32(0), "V2Router: zero commitment arg");
        bytes32 userBoundNonce = crypto.poseidon2Compress(crypto.poseidon2(bytes32(user)), nonce);
        bytes32 routerHash = crypto.poseidon2(this.address);
        return crypto.poseidon2Compress(crypto.poseidon2Compress(routerHash, routerHash), userBoundNonce);
    }

    function _ensureDeadline(uint64 deadlineMs) internal view {
        require(block.timestamp <= deadlineMs, "V2Router: EXPIRED");
    }

    function _depositRouterFrc20ToVault(address token, uint128 amount) internal {
        require(IFRC20(token).approve(vault, uint256(amount)), "V2Router: approve failed");
        require(IFortSwapVault(vault).depositDirectToPool(this.address, token, amount), "V2Router: vault deposit failed");
        trackedRouterFrc20[token] = IFRC20(token).balanceOf(this.address);
    }

    function _prepareSwap(
        uint256 amountIn,
        uint256 minOut,
        address tokenIn,
        address tokenOut
    ) internal view returns (address pair, address t0, uint256 amountOut) {
        pair = IFortSwapV2Factory(factory).getPair(tokenIn, tokenOut);
        require(pair != address(0), "V2Router: pair not found");
        t0 = IFortSwapV2Pair(pair).token0();
        (uint128 r0, uint128 r1, ) = IFortSwapV2Pair(pair).getReserves();
        uint256 reserveIn = tokenIn == t0 ? uint256(r0) : uint256(r1);
        uint256 reserveOut = tokenIn == t0 ? uint256(r1) : uint256(r0);
        amountOut = getAmountOut(amountIn, reserveIn, reserveOut);
        require(amountOut >= minOut, "V2Router: INSUFFICIENT_OUTPUT_AMOUNT");
    }

    function _execPairSwapDirect(
        address pair,
        address t0,
        address tokenIn,
        uint256 outAmt,
        bytes40 to
    ) internal {
        uint256 o0 = tokenIn == t0 ? 0 : outAmt;
        uint256 o1 = tokenIn == t0 ? outAmt : 0;
        IFortSwapV2Pair(pair).swap(o0, o1, to, bytes(""));
    }

    function _execPairSwapClaim(
        address pair,
        address t0,
        address tokenIn,
        uint256 outAmt,
        bytes32 target,
        uint8 mode
    ) internal {
        uint256 o0 = tokenIn == t0 ? 0 : outAmt;
        uint256 o1 = tokenIn == t0 ? outAmt : 0;
        bytes32 c0 = tokenIn == t0 ? bytes32(0) : target;
        bytes32 c1 = tokenIn == t0 ? target : bytes32(0);
        if (mode == 1) {
            IFortSwapV2Pair(pair).swapToTokenClaim(o0, o1, c0, c1);
        } else {
            IFortSwapV2Pair(pair).swapToShieldedClaim(o0, o1, c0, c1);
        }
    }

    function _removeLiqDirect(
        address a,
        address b,
        uint256 lp,
        uint256 minA,
        uint256 minB,
        bytes40 toA,
        bytes40 toB,
        uint64 deadlineMs
    ) internal returns (uint256 amountA, uint256 amountB) {
        _ensureDeadline(deadlineMs);
        require(lp > 0 && toA != bytes40(0) && toB != bytes40(0), "V2Router: bad remove");
        address pair = IFortSwapV2Factory(factory).getPair(a, b);
        require(pair != address(0), "V2Router: pair not found");
        address t0 = IFortSwapV2Pair(pair).token0();
        bytes40 c0 = a == t0 ? toA : toB;
        bytes40 c1 = a == t0 ? toB : toA;
        _pullLpToPair(pair, lp);
        (uint256 amount0, uint256 amount1) = IFortSwapV2Pair(pair).burnTo(c0, c1);
        amountA = a == t0 ? amount0 : amount1;
        amountB = a == t0 ? amount1 : amount0;
        require(amountA >= minA && amountB >= minB, "V2Router: slippage");
        emit RouterLiquidityRemoved(msg.sender, pair, amount0, amount1, lp);
    }

    function _removeLiqClaims(
        address a,
        address b,
        uint256 lp,
        uint256 minA,
        uint256 minB,
        bytes32 rA,
        bytes32 rB,
        uint64 deadlineMs
    ) internal returns (uint256 amountA, uint256 amountB) {
        _ensureDeadline(deadlineMs);
        require(lp > 0 && rA != bytes32(0) && rB != bytes32(0), "V2Router: bad remove");
        address pair = IFortSwapV2Factory(factory).getPair(a, b);
        require(pair != address(0), "V2Router: pair not found");
        address t0 = IFortSwapV2Pair(pair).token0();
        bytes32 c0 = a == t0 ? rA : rB;
        bytes32 c1 = a == t0 ? rB : rA;
        _pullLpToPair(pair, lp);
        (uint256 amount0, uint256 amount1) = IFortSwapV2Pair(pair).burnToClaims(c0, c1);
        amountA = a == t0 ? amount0 : amount1;
        amountB = a == t0 ? amount1 : amount0;
        require(amountA >= minA && amountB >= minB, "V2Router: slippage");
        emit RouterLiquidityRemoved(msg.sender, pair, amount0, amount1, lp);
    }

    function _unwrapWfortAndHandleExcess(
        bytes32 benefOrClaim,
        bool excessToClaim,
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
            require(benefOrClaim != bytes32(0), "V2Router: excess requires beneficiary");
            _depositRouterFrc20ToVault(wfort, uint128(excess));
            if (excessToClaim) {
                require(
                    IFortSwapVault(vault).poolEmitShieldedClaim(wfort, benefOrClaim, uint128(excess)),
                    "V2Router: excess claim failed"
                );
            } else {
                tag40 benef = tag40.forSelf(benefOrClaim);
                userCredit[benef][wfort] += uint128(excess);
                emit CreditDeposited(benef, wfort, uint128(excess));
            }
        } else {
            trackedRouterFrc20[wfort] = IFRC20(wfort).balanceOf(this.address);
        }
    }

    function _addLiquidityFor(
        tag40 user,
        address tokenA,
        address tokenB,
        uint256 amountADesired,
        uint256 amountBDesired,
        uint256 amountAMin,
        uint256 amountBMin,
        bytes40 to,
        bool toSelf,
        uint64 deadlineMs
    ) internal returns (uint256 amountA, uint256 amountB, uint256 liquidity) {
        _ensureDeadline(deadlineMs);
        require(user != tag40(0) && (toSelf || to != bytes40(0)), "V2Router: zero to");
        require(amountADesired > 0 && amountBDesired > 0, "V2Router: zero desired");

        address pair = IFortSwapV2Factory(factory).getPair(tokenA, tokenB);
        if (pair == address(0)) {
            pair = IFortSwapV2Factory(factory).createPair(tokenA, tokenB);
        }

        address t0 = IFortSwapV2Pair(pair).token0();
        (uint128 r0, uint128 r1, ) = IFortSwapV2Pair(pair).getReserves();
        uint256 reserveA = tokenA == t0 ? uint256(r0) : uint256(r1);
        uint256 reserveB = tokenA == t0 ? uint256(r1) : uint256(r0);

        if (reserveA == 0 && reserveB == 0) {
            amountA = amountADesired;
            amountB = amountBDesired;
        } else {
            uint256 amountBOptimal = _mulDivU128Denom(amountADesired, reserveB, reserveA);
            if (amountBOptimal <= amountBDesired) {
                require(amountBOptimal >= amountBMin, "V2Router: INSUFFICIENT_B_AMOUNT");
                amountA = amountADesired;
                amountB = amountBOptimal;
            } else {
                uint256 amountAOptimal = _mulDivU128Denom(amountBDesired, reserveA, reserveB);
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

        bool mintToRouter = toSelf || address(to) == this.address;
        bytes40 lpTo = mintToRouter ? tag40.forContract(this.address, pair) : to;
        liquidity = IFortSwapV2Pair(pair).mint(lpTo);
        if (mintToRouter) {
            userLpCredit[user][pair] += liquidity;
            trackedRouterFrc20[pair] = IFRC20(pair).balanceOf(this.address);
        }
        emit RouterLiquidityAdded(user, pair, amountA, amountB, liquidity);
    }

    /// @notice Atomic receiver hook for `IFRC20Push.transferAndCall`, `IWFORT.depositAndCall`,
    ///         `IFRC2634ScopedPermit.consumeScopedPermitAndCall`, and `FortSwapV2Pair.transferAndCall`.
    ///         Supports 40 B credit (token or LP, `tag40` verified against Router), 112 B direct swap,
    ///         105 B claim swap (modes 1/2), and 1920 B token->FORT swap+unwrap (modes 4/5).
    ///         Mode 3 (201 B) is permanently removed.
    function onFRC20Received(bytes40 from, uint256 amount, bytes memory data) external nonReentrant returns (bytes4) {
        require(from != bytes40(0), "V2Router: zero sender");
        require(amount > 0 && amount <= uint256(type(uint128).max), "V2Router: invalid amount");
        address token = address(msg.sender);
        uint256 curBal = IFRC20(token).balanceOf(this.address);
        require(curBal >= trackedRouterFrc20[token] + amount, "V2Router: push delta mismatch");
        trackedRouterFrc20[token] = curBal;

        // Check if pushed token is a factory-created FortSwapV2Pair LP token (solves EOA LP removal!).
        bool isFactoryPair = false;
        try IFortSwapV2Pair(token).token0() returns (address lpT0) {
            try IFortSwapV2Pair(token).token1() returns (address lpT1) {
                isFactoryPair = (IFortSwapV2Factory(factory).getPair(lpT0, lpT1) == token);
            } catch {}
        } catch {}
        if (isFactoryPair) {
            require(data.length == 40, "V2Router: LP push requires 40B beneficiary");
            tag40 lpBenef = abi.decode(data, (tag40));
            require(lpBenef != tag40(0), "V2Router: zero beneficiary");
            userLpCredit[lpBenef][token] += amount;
            return FRC20_RECEIVER_OK;
        }

        _depositRouterFrc20ToVault(token, uint128(amount));

        if (data.length == 40) {
            tag40 benef40 = abi.decode(data, (tag40));
            require(benef40 != tag40(0), "V2Router: zero beneficiary");
            userCredit[benef40][token] += uint128(amount);
            emit CreditDeposited(benef40, token, uint128(amount));
            return FRC20_RECEIVER_OK;
        }

        if (data.length == 112) {
            (address sTokenOut, bytes40 sTo, uint256 sMinOut, uint64 sDeadline) = abi.decode(
                data,
                (address, bytes40, uint256, uint64)
            );
            _ensureDeadline(sDeadline);
            require(sTo != bytes40(0), "V2Router: zero to");
            (address sPair, address sT0, uint256 sOut) = _prepareSwap(amount, sMinOut, token, sTokenOut);
            require(IFortSwapVault(vault).poolTransferCredit(token, sPair, uint128(amount)), "V2Router: fund pair failed");
            _execPairSwapDirect(sPair, sT0, token, sOut, sTo);
            emit RouterSwap(from, sPair, token, sTokenOut, amount, sOut);
            return FRC20_RECEIVER_OK;
        }

        if (data.length == 105) {
            uint8 mode = uint8(data[0]);
            require(mode == 1 || mode == 2, "V2Router: invalid mode");
            (, address cTokenOut, bytes32 cClaim, uint256 cMinOut, uint64 cDeadline) = abi.decode(
                data,
                (uint8, address, bytes32, uint256, uint64)
            );
            _ensureDeadline(cDeadline);
            require(cClaim != bytes32(0), "V2Router: zero claim");
            (address cPair, address cT0, uint256 cOut) = _prepareSwap(amount, cMinOut, token, cTokenOut);
            require(IFortSwapVault(vault).poolTransferCredit(token, cPair, uint128(amount)), "V2Router: fund pair failed");
            _execPairSwapClaim(cPair, cT0, token, cOut, cClaim, mode);
            emit RouterSwap(from, cPair, token, cTokenOut, amount, cOut);
            return FRC20_RECEIVER_OK;
        }

        if (data.length == 1920 && (uint8(data[0]) == 4 || uint8(data[0]) == 5)) {
            (
                uint8 fMode,
                bytes32 fBenefOrClaim,
                uint256 fMinOutFORT,
                uint256 fPayoutFORT,
                uint64 fDeadline,
                bytes memory fEnvelope
            ) = abi.decode(data, (uint8, bytes32, uint256, uint256, uint64, bytes));
            _ensureDeadline(fDeadline);
            require(token != wfort, "V2Router: same token");
            (address fPair, address fT0, uint256 fOut) = _prepareSwap(amount, fMinOutFORT, token, wfort);
            require(IFortSwapVault(vault).poolTransferCredit(token, fPair, uint128(amount)), "V2Router: fund pair failed");
            _execPairSwapDirect(fPair, fT0, token, fOut, tag40.forContract(this.address, wfort));
            _unwrapWfortAndHandleExcess(fBenefOrClaim, fMode == 5, fOut, fPayoutFORT, fEnvelope);
            emit RouterSwap(from, fPair, token, wfort, amount, fOut);
            return FRC20_RECEIVER_OK;
        }

        revert("V2Router: invalid receiver data");
    }

    /// @notice Beneficiary-bound, domain-separated (`this.address`, `chainId`, `genesisHash`), expiry-checked,
    ///         single-use ZK-proven deposit of ANY unmodified FRC-20 token across distinct per-contract scoped tags.
    function depositFRC20WithTagProof(
        private bytes32 spendSk,
        private bytes32 tagSalt,
        address asset,
        bytes32 assetHash,
        bytes32 tokenOwnerTag,
        bytes32 domainSep,
        bytes32 routerHash,
        bytes32 beneficiaryHash,
        bytes32 depositNonce,
        bytes32 depositNf,
        uint64 expiryMs,
        uint128 amount,
        bytes memory zkProof
    ) external shielded returns (bool) {
        circuit {
            bytes32 tagCtx = poseidon2(0x46540106, assetHash, tagSalt);
            require(poseidon2(0x46540107, spendSk, tagCtx) == tokenOwnerTag);
            require(poseidon2(0x46545201, domainSep, spendSk, depositNonce) == depositNf);
            bind(asset);
            bind(routerHash);
            bind(beneficiaryHash);
            bind(expiryMs);
            bind(amount);
        }

        _enter();
        require(domainSeparator != bytes32(0) && domainSep == domainSeparator, "V2Router: domain mismatch");
        require(block.timestamp <= expiryMs, "V2Router: EXPIRED");
        require(asset != address(0), "V2Router: zero asset");
        require(assetHash == crypto.poseidon2(asset), "V2Router: assetHash mismatch");
        require(routerHash == crypto.poseidon2(this.address), "V2Router: routerHash mismatch");
        require(beneficiaryHash == crypto.poseidon2(bytes32(msg.sender)), "V2Router: beneficiary mismatch");
        require(depositNonce != bytes32(0) && depositNf != bytes32(0), "V2Router: zero nonce");
        require(!usedTagProofNullifier[depositNf], "V2Router: proof already spent");
        require(amount > 0, "V2Router: zero amount");
        usedTagProofNullifier[depositNf] = true;

        uint256 beforeBal = IFRC20(asset).balanceOf(this.address);
        require(
            IFRC20(asset).transferFrom(tag40.forContract(tokenOwnerTag, asset), this.address, uint256(amount)),
            "V2Router: transferFrom failed"
        );
        uint256 afterBal = IFRC20(asset).balanceOf(this.address);
        require(afterBal >= beforeBal && (afterBal - beforeBal) == uint256(amount), "V2Router: delta mismatch");

        _depositRouterFrc20ToVault(asset, amount);
        userCredit[msg.sender][asset] += amount;
        emit CreditDeposited(msg.sender, asset, amount);
        _exit();
        return true;
    }

    /// @notice Beneficiary-bound FRC-34Escrow credit into `userCredit[msg.sender][asset]`.
    function depositFRC34Escrow(address asset, uint128 amount, bytes32 depositNonce) external nonReentrant returns (bool) {
        require(asset != address(0) && amount > 0 && depositNonce != bytes32(0), "V2Router: invalid escrow deposit");
        bytes32 userBoundNonce = crypto.poseidon2Compress(crypto.poseidon2(bytes32(msg.sender)), depositNonce);
        require(
            IFortSwapVault(vault).depositDirectToPoolFRC34Escrow(this.address, asset, amount, userBoundNonce),
            "V2Router: vault escrow deposit failed"
        );
        userCredit[msg.sender][asset] += amount;
        emit CreditDeposited(msg.sender, asset, amount);
        return true;
    }

    /// @notice Withdraws unused router credit directly to `recipient` (FRC-20 `tag40` or opted-in FRC-34Escrow contract).
    function withdrawCredit(address asset, uint128 amount, bytes40 recipient) external nonReentrant returns (bool) {
        require(amount > 0 && recipient != bytes40(0), "V2Router: invalid withdraw");
        require(userCredit[msg.sender][asset] >= amount, "V2Router: insufficient credit");
        userCredit[msg.sender][asset] -= amount;
        require(IFortSwapVault(vault).poolDisburseDirect(asset, recipient, amount), "V2Router: disburse failed");
        emit CreditWithdrawn(msg.sender, asset, recipient, amount);
        return true;
    }

    /// @notice Shorter FRC-34 exit: withdraws unused router credit into a token-level FRC-34 escrow claim
    ///         (or direct FRC-20 transfer to `tag40.forContract(claimCommitment, asset)` for FRC-20 assets).
    function withdrawCreditToClaim(address asset, uint128 amount, bytes32 claimCommitment) external nonReentrant returns (bool) {
        require(amount > 0 && claimCommitment != bytes32(0), "V2Router: invalid claim withdraw");
        require(userCredit[msg.sender][asset] >= amount, "V2Router: insufficient credit");
        userCredit[msg.sender][asset] -= amount;
        require(IFortSwapVault(vault).poolDisburseToClaim(asset, claimCommitment, amount), "V2Router: claim disburse failed");
        emit CreditWithdrawn(msg.sender, asset, tag40.forContract(claimCommitment, asset), amount);
        return true;
    }

    /// @notice Unwraps unused `WFORT` router credit directly into a sealed native FORT note.
    function withdrawCreditAsFORT(uint128 amount, bytes memory sealedEnvelope) external nonReentrant returns (bool) {
        require(amount > 0, "V2Router: zero withdraw");
        require(userCredit[msg.sender][wfort] >= amount, "V2Router: insufficient WFORT credit");
        userCredit[msg.sender][wfort] -= amount;
        require(
            IFortSwapVault(vault).poolDisburseDirect(wfort, tag40.forContract(this.address, wfort), amount),
            "V2Router: WFORT disburse failed"
        );
        bytes32 cm = IWFORT(wfort).withdraw(amount, sealedEnvelope);
        require(cm != bytes32(0), "V2Router: WFORT unwrap failed");
        trackedRouterFrc20[wfort] = IFRC20(wfort).balanceOf(this.address);
        emit CreditWithdrawn(msg.sender, wfort, bytes40(0), amount);
        return true;
    }

    /// @notice Atomic liquidity addition with optimal ratio, slippage bounds, and `deadlineMs` (ms).
    function addLiquidity(
        address tokenA,
        address tokenB,
        uint256 amountADesired,
        uint256 amountBDesired,
        uint256 amountAMin,
        uint256 amountBMin,
        bytes40 to,
        uint64 deadlineMs
    ) external nonReentrant returns (uint256 amountA, uint256 amountB, uint256 liquidity) {
        return _addLiquidityFor(msg.sender, tokenA, tokenB, amountADesired, amountBDesired, amountAMin, amountBMin, to, false, deadlineMs);
    }

    /// @notice Adds liquidity to a `WFORT / token` pair from credited `userCredit[msg.sender][wfort]`
    ///         (funded via `WFORT.depositAndCall(router, myRouterTag40)`) and `userCredit[msg.sender][token]`.
    ///         Custodies LP shares in `userLpCredit[msg.sender][pair]` and leaves any unused leg in `userCredit`.
    function addLiquidityFORT(
        address token,
        uint256 amountFORT,
        uint256 amountToken,
        uint256 minFORT,
        uint256 minToken,
        uint64 deadlineMs
    ) external nonReentrant returns (uint256 a, uint256 b, uint256 lp) {
        require(token != address(0) && token != wfort, "V2Router: invalid FORT pair token");
        return _addLiquidityFor(msg.sender, wfort, token, amountFORT, amountToken, minFORT, minToken, bytes40(0), true, deadlineMs);
    }

    function _pullLpToPair(address pair, uint256 liquidity) internal {
        require(userLpCredit[msg.sender][pair] >= liquidity, "V2Router: push LP via pair.transferAndCall");
        userLpCredit[msg.sender][pair] -= liquidity;
        require(IFRC20(pair).transfer(pair, liquidity), "V2Router: LP transfer failed");
        trackedRouterFrc20[pair] = IFRC20(pair).balanceOf(this.address);
    }

    /// @notice Atomic liquidity removal sending tokenA to `toA` and tokenB to `toB` (FRC-20 / WFORT `tag40`s).
    function removeLiquidity(
        address tokenA,
        address tokenB,
        uint256 liquidity,
        uint256 amountAMin,
        uint256 amountBMin,
        bytes40 toA,
        bytes40 toB,
        uint64 deadlineMs
    ) external nonReentrant returns (uint256 amountA, uint256 amountB) {
        return _removeLiqDirect(tokenA, tokenB, liquidity, amountAMin, amountBMin, toA, toB, deadlineMs);
    }

    /// @notice Shorter exit liquidity removal: pays FRC-34 legs into token escrow claims and FRC-20 legs
    ///         to direct raw 32-byte recipients in one transaction.
    function removeLiquidityToClaims(
        address a,
        address b,
        uint256 lp,
        uint256 minA,
        uint256 minB,
        bytes32 toOrClaimA,
        bytes32 toOrClaimB,
        uint64 deadlineMs
    ) external nonReentrant returns (uint256 amountA, uint256 amountB) {
        return _removeLiqClaims(a, b, lp, minA, minB, toOrClaimA, toOrClaimB, deadlineMs);
    }

    /// @notice Removes liquidity from a `WFORT / token` pair, paying `token` to `toToken` (raw 32-byte FRC-20 tag or
    ///         FRC-34 token claim) and unwrapping exact `payoutFORT` into a sealed native FORT note while
    ///         crediting any `(amountFORT - payoutFORT)` excess into `userCredit[msg.sender][wfort]`.
    function removeLiquidityFORT(
        address token,
        uint256 lp,
        uint256 minToken,
        uint256 minFORT,
        bytes32 toToken,
        uint256 payoutFORT,
        bytes memory sealedEnvelope,
        uint64 deadlineMs
    ) external nonReentrant returns (uint256 amountToken, uint256 amountFORT) {
        require(token != address(0) && token != wfort, "V2Router: invalid FORT pair token");
        (amountToken, amountFORT) = _removeLiqClaims(
            token, wfort, lp, minToken, minFORT, toToken, bytes32(this.address), deadlineMs
        );
        _unwrapWfortAndHandleExcess(bytes32(msg.sender), false, amountFORT, payoutFORT, sealedEnvelope);
    }

    function _debitAndFundSwap(
        uint256 amountIn,
        uint256 minOut,
        address tokenIn,
        address tokenOut,
        uint64 deadlineMs
    ) internal returns (address pair, address t0, uint256 amountOut) {
        _ensureDeadline(deadlineMs);
        require(amountIn > 0 && amountIn <= uint256(type(uint128).max), "V2Router: invalid amountIn");
        (pair, t0, amountOut) = _prepareSwap(amountIn, minOut, tokenIn, tokenOut);
        require(userCredit[msg.sender][tokenIn] >= uint128(amountIn), "V2Router: insufficient credit");
        userCredit[msg.sender][tokenIn] -= uint128(amountIn);
        require(IFortSwapVault(vault).poolTransferCredit(tokenIn, pair, uint128(amountIn)), "V2Router: fund pair failed");
    }

    /// @notice Atomic front-run-safe exact-input swap with `amountOutMin` and `deadlineMs` (ms).
    function swapExactTokensForTokens(
        uint256 amountIn,
        uint256 amountOutMin,
        address tokenIn,
        address tokenOut,
        bytes40 to,
        uint64 deadlineMs
    ) external nonReentrant returns (uint256 amountOut) {
        require(to != bytes40(0), "V2Router: zero to");
        (address pair, address t0, uint256 outAmt) = _debitAndFundSwap(amountIn, amountOutMin, tokenIn, tokenOut, deadlineMs);
        amountOut = outAmt;
        _execPairSwapDirect(pair, t0, tokenIn, amountOut, to);
        emit RouterSwap(bytes40(msg.sender), pair, tokenIn, tokenOut, amountIn, amountOut);
    }

    /// @notice Atomic exact-input swap from `tokenIn` into native FORT: swaps into `WFORT`, unwraps exact
    ///         `payoutFORT` via `IWFORT(wfort).withdraw(payoutFORT, sealedEnvelope)`, and credits any
    ///         `(amountOut - payoutFORT)` excess into `userCredit[msg.sender][wfort]`.
    function swapExactTokensForFORT(
        uint256 amountIn,
        uint256 minOutFORT,
        address tokenIn,
        uint256 payoutFORT,
        bytes memory sealedEnvelope,
        uint64 deadlineMs
    ) external nonReentrant returns (uint256 amountOut) {
        require(tokenIn != address(0) && tokenIn != wfort, "V2Router: invalid tokenIn");
        (address pair, address t0, uint256 outAmt) = _debitAndFundSwap(amountIn, minOutFORT, tokenIn, wfort, deadlineMs);
        amountOut = outAmt;
        _execPairSwapDirect(pair, t0, tokenIn, amountOut, tag40.forContract(this.address, wfort));
        _unwrapWfortAndHandleExcess(bytes32(msg.sender), false, amountOut, payoutFORT, sealedEnvelope);
        emit RouterSwap(bytes40(msg.sender), pair, tokenIn, wfort, amountIn, amountOut);
    }

    /// @notice Atomic front-run-safe exact-input swap emitting output into a shielded Vault claim (B3).
    function swapExactTokensToShieldedClaim(
        uint256 amountIn,
        uint256 amountOutMin,
        address tokenIn,
        address tokenOut,
        bytes32 claimCommitment,
        uint64 deadlineMs
    ) external nonReentrant returns (uint256 amountOut) {
        require(claimCommitment != bytes32(0), "V2Router: zero claim");
        (address pair, address t0, uint256 outAmt) = _debitAndFundSwap(amountIn, amountOutMin, tokenIn, tokenOut, deadlineMs);
        amountOut = outAmt;
        _execPairSwapClaim(pair, t0, tokenIn, amountOut, claimCommitment, 2);
        emit RouterSwap(bytes40(msg.sender), pair, tokenIn, tokenOut, amountIn, amountOut);
    }

    /// @notice Shorter exit swap: emits output directly into a token-level FRC-34 escrow claim
    ///         (or direct FRC-20 recipient tag) without intermediate Vault notes.
    ///         Privacy tradeoff: the token claim is linkable to the swap tx; use `swapExactTokensToShieldedClaim`
    ///         plus Vault note redemption when swap-to-exit unlinkability is required.
    function swapExactTokensToTokenClaim(
        uint256 amountIn,
        uint256 minOut,
        address tokenIn,
        address tokenOut,
        bytes32 claim,
        uint64 deadlineMs
    ) external nonReentrant returns (uint256 amountOut) {
        require(claim != bytes32(0), "V2Router: zero claim");
        (address pair, address t0, uint256 outAmt) = _debitAndFundSwap(amountIn, minOut, tokenIn, tokenOut, deadlineMs);
        amountOut = outAmt;
        _execPairSwapClaim(pair, t0, tokenIn, amountOut, claim, 1);
        emit RouterSwap(bytes40(msg.sender), pair, tokenIn, tokenOut, amountIn, amountOut);
    }
}
