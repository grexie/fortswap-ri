// SPDX-License-Identifier: MIT
pragma forlica ^0.9.0;

import "../interfaces/IFRC165.for";
import "../interfaces/IFRC20.for";
import "../interfaces/IFortSwapVault.for";
import "../interfaces/IFortSwapV2.for";
import "../libraries/FixedPointMath.for";

/// @title FortSwapV2Pair — Shielded Uniswap V2 Constant-Product AMM for Any FRC-20 / WFORT / FRC-34 Pair
/// @notice Faithful integer-only Uniswap V2 core (x * y = k, 0.30% LP fee, optional 1/6th protocol fee,
///         MINIMUM_LIQUIDITY = 1000, UQ112x112 TWAP cumulative price oracles, flash swaps) upgraded with:
///         1. Universal settlement via `ShieldedAssetVault` (FRC-20, WFORT, FRC-34Escrow, & Legacy FRC-34)
///            with MEV-safe intent-bound funding consumption (`consumeBoundFunding`).
///         2. Exact 512-bit K-invariant arithmetic (`mul512` / `mulDiv`) across the full `uint128` reserve range.
///         3. `IFRC20Push` (`transferAndCall`) for single-tx EOA LP deposits into `FortSwapV2Router`.
///         4. Native FIP-114 Level 2 Shielded LP Merkle Tree (`lpNotes`) with slippage & deadline bounds.
contract FortSwapV2Pair is IFortSwapV2Pair, IFRC20Push, IFRC165 {
    uint256 public constant MINIMUM_LIQUIDITY = 1000;
    uint256 private constant Q112 = 0x10000000000000000000000000000;
    bytes4 private constant FRC20_RECEIVER_OK = bytes4(0x150b7a02);

    address public factory;
    address public vault;
    address public token0;
    address public token1;
    bytes32 public genesisHash;
    bytes32 public domainSeparator;

    uint128 private reserve0;
    uint128 private reserve1;
    uint64 private blockTimestampLast;

    uint256 public price0CumulativeLast;
    uint256 public price1CumulativeLast;
    uint256 public kLast;

    uint256 public totalSupply;
    mapping(tag40 => uint256) public balanceOf;
    mapping(tag40 => mapping(tag40 => uint256)) public allowance;

    /// Depth-20 KoalaBear Poseidon2 shielded LP note tree (`DOM_FS_LP_V2 = 0x46545303`).
    noteset private lpNotes;
    mapping(bytes32 => bool) private seenLpNotes;

    uint8 private unlocked;

    event Mint(tag40 indexed sender, uint256 amount0, uint256 amount1, uint256 liquidity);
    event ShieldedMintLP(bytes32 outCm0, bytes32 outCm1, uint128 liquidity, uint256 amount0, uint256 amount1, bytes32 auxHash, bytes encryptedNotes);
    event ShieldedTransferLP(bytes32 indexed nf0, bytes32 indexed nf1, bytes32 outCm0, bytes32 outCm1, bytes32 auxHash, bytes encryptedNotes);
    event Burn(tag40 indexed sender, uint256 amount0, uint256 amount1, bytes40 indexed to);
    event ShieldedBurnLP(bytes32 indexed nf0, bytes32 indexed nf1, bytes32 changeCm, uint128 liquidityBurned, uint256 amount0, uint256 amount1, bytes32 claimCommitment0, bytes32 claimCommitment1, bytes32 auxHash, bytes encryptedNotes);
    event Swap(tag40 indexed sender, uint256 amount0In, uint256 amount1In, uint256 amount0Out, uint256 amount1Out, bytes40 indexed to);
    event ShieldedSwap(uint256 amount0In, uint256 amount1In, uint256 amount0Out, uint256 amount1Out, bytes32 claimCommitment0, bytes32 claimCommitment1);
    event Sync(uint128 reserve0, uint128 reserve1);
    event Transfer(tag40 indexed from, tag40 indexed to, uint256 value);
    event Approval(tag40 indexed owner, tag40 indexed spender, uint256 value);

    modifier lock() {
        require(unlocked == 1, "V2: LOCKED");
        unlocked = 0;
        _;
        unlocked = 1;
    }

    constructor(address _vault, address _token0, address _token1, uint64 _chainId, bytes32 _genesisHash) {
        factory = address(msg.sender);
        vault = _vault;
        token0 = _token0;
        token1 = _token1;
        unlocked = 1;
        if (_chainId > 0) {
            require(_genesisHash != bytes32(0), "V2: zero genesisHash");
            genesisHash = _genesisHash;
            bytes32 baseDom = crypto.poseidon2Compress(
                crypto.poseidon2(this.address),
                crypto.poseidon2(_chainId)
            );
            domainSeparator = crypto.poseidon2Compress(baseDom, crypto.poseidon2(_genesisHash));
        }
    }

    function getReserves() external view returns (uint128 _reserve0, uint128 _reserve1, uint64 _blockTimestampLast) {
        return (reserve0, reserve1, blockTimestampLast);
    }

    function lpMerkleRoot() external view returns (bytes32) {
        return lpNotes.root();
    }

    function lpNextLeafIndex() external view returns (uint64) {
        return lpNotes.nextIndex();
    }

    function isValidLpRoot(bytes32 root) external view returns (bool) {
        return lpNotes.isValidRoot(root);
    }

    function isLpNullified(bytes32 nf) external view returns (bool) {
        return lpNotes.isNullified(nf);
    }

    function approve(tag40 spender, uint256 value) external returns (bool) {
        allowance[msg.sender][spender] = value;
        emit Approval(msg.sender, spender, value);
        return true;
    }

    function transfer(tag40 to, uint256 value) external returns (bool) {
        require(to != tag40(0), "V2: zero to");
        require(balanceOf[msg.sender] >= value, "V2: insufficient LP");
        balanceOf[msg.sender] -= value;
        balanceOf[to] += value;
        emit Transfer(msg.sender, to, value);
        return true;
    }

    function transferFrom(tag40 from, tag40 to, uint256 value) external returns (bool) {
        require(to != tag40(0), "V2: zero to");
        require(allowance[from][msg.sender] >= value, "V2: insufficient allowance");
        require(balanceOf[from] >= value, "V2: insufficient LP");
        allowance[from][msg.sender] -= value;
        balanceOf[from] -= value;
        balanceOf[to] += value;
        emit Transfer(from, to, value);
        return true;
    }

    function transferAndCall(address to, uint256 value, bytes memory data) external returns (bool) {
        require(to != address(0), "V2: zero to");
        tag40 from = msg.sender;
        tag40 toTag = tag40.forSelf(to);
        require(balanceOf[from] >= value, "V2: insufficient LP");
        balanceOf[from] -= value;
        balanceOf[toTag] += value;
        emit Transfer(from, toTag, value);
        bytes4 magic = IFRC20Receiver(to).onFRC20Received(bytes40(from), value, data);
        require(magic == FRC20_RECEIVER_OK, "V2: receiver rejected");
        return true;
    }

    function _pullBoundFunding(bytes32 intentHash) internal {
        IFortSwapVault(vault).consumeBoundFunding(token0, intentHash, type(uint128).max);
        IFortSwapVault(vault).consumeBoundFunding(token1, intentHash, type(uint128).max);
    }

    function _update(uint256 balance0, uint256 balance1, uint128 _reserve0, uint128 _reserve1) internal {
        require(balance0 <= uint256(type(uint128).max) && balance1 <= uint256(type(uint128).max), "V2: OVERFLOW");
        uint64 ts = block.timestamp;
        if (ts > blockTimestampLast && _reserve0 != 0 && _reserve1 != 0) {
            uint256 timeElapsed = uint256(ts - blockTimestampLast);
            unchecked {
                price0CumulativeLast += FixedPointMath.mulDiv(uint256(_reserve1), Q112, uint256(_reserve0)) * timeElapsed;
                price1CumulativeLast += FixedPointMath.mulDiv(uint256(_reserve0), Q112, uint256(_reserve1)) * timeElapsed;
            }
        }
        reserve0 = uint128(balance0);
        reserve1 = uint128(balance1);
        blockTimestampLast = ts;
        emit Sync(reserve0, reserve1);
    }

    function _mintFee(uint128 _reserve0, uint128 _reserve1) internal returns (bool feeOn) {
        address feeTo = IFortSwapV2Factory(factory).feeTo();
        feeOn = feeTo != address(0);
        uint256 _kLast = kLast;
        if (feeOn) {
            if (_kLast != 0) {
                uint256 rootK = FixedPointMath.sqrt(uint256(_reserve0) * uint256(_reserve1));
                uint256 rootKLast = FixedPointMath.sqrt(_kLast);
                if (rootK > rootKLast) {
                    uint256 numerator = totalSupply * (rootK - rootKLast);
                    uint256 denominator = rootK * 5 + rootKLast;
                    uint256 liquidity = numerator / denominator;
                    if (liquidity > 0) {
                        tag40 feeToTag = tag40.forSelf(feeTo);
                        totalSupply += liquidity;
                        balanceOf[feeToTag] += liquidity;
                        emit Transfer(tag40(0), feeToTag, liquidity);
                    }
                }
            }
        } else if (_kLast != 0) {
            kLast = 0;
        }
    }

    function _computeMintLiquidity(uint256 amount0, uint256 amount1, uint128 _r0, uint128 _r1) internal returns (uint256 liquidity) {
        if (totalSupply == 0) {
            uint256 root = FixedPointMath.sqrt(amount0 * amount1);
            require(root > MINIMUM_LIQUIDITY, "V2: INSUFFICIENT_INITIAL_LIQUIDITY");
            liquidity = root - MINIMUM_LIQUIDITY;
            totalSupply += MINIMUM_LIQUIDITY;
            balanceOf[tag40(0)] += MINIMUM_LIQUIDITY;
        } else {
            liquidity = FixedPointMath.min(
                FixedPointMath.mulDiv(amount0, totalSupply, uint256(_r0)),
                FixedPointMath.mulDiv(amount1, totalSupply, uint256(_r1))
            );
        }
        require(liquidity > 0, "V2: INSUFFICIENT_LIQUIDITY_MINTED");
    }

    /// @notice Standard Uniswap V2 public LP mint using newly credited Vault balances or intent-bound funding
    ///         (bound strictly to `(uint8(1), bytes32(msg.sender), bytes32(to))` so third parties cannot front-run partial mints).
    function mint(tag40 to) external lock returns (uint256 liquidity) {
        require(to != tag40(0), "V2: zero to");
        _pullBoundFunding(crypto.poseidon2(abi.encode(uint8(1), bytes32(msg.sender), bytes32(to))));
        uint128 _r0 = reserve0;
        uint128 _r1 = reserve1;
        uint256 bal0 = uint256(IFortSwapVault(vault).poolBalance(this.address, token0));
        uint256 bal1 = uint256(IFortSwapVault(vault).poolBalance(this.address, token1));
        uint256 amount0 = bal0 - uint256(_r0);
        uint256 amount1 = bal1 - uint256(_r1);

        bool feeOn = _mintFee(_r0, _r1);
        liquidity = _computeMintLiquidity(amount0, amount1, _r0, _r1);
        totalSupply += liquidity;
        balanceOf[to] += liquidity;
        emit Transfer(tag40(0), to, liquidity);

        _update(bal0, bal1, _r0, _r1);
        if (feeOn) {
            kLast = uint256(reserve0) * uint256(reserve1);
        }
        emit Mint(msg.sender, amount0, amount1, liquidity);
    }

    /// @notice FIP-114 Level 2 Shielded LP Mint: mints newly earned LP shares directly into private
    ///         KoalaBear Poseidon2 Merkle leaves (`lpNotes`) without revealing the LP's wallet address.
    ///         Slippage- and deadline-protected: `minLiquidity <= mintedLiquidity <= actualLiquidity`.
    function shieldedMintLP(
        private bytes32 outStealth0,
        private bytes32 outBlind0,
        private uint128 valOut0,
        private bytes32 outStealth1,
        private bytes32 outBlind1,
        private uint128 valOut1,
        bytes32 domainSep,
        uint128 mintedLiquidity,
        uint128 minLiquidity,
        uint64 deadlineMs,
        bytes32 outCm0,
        bytes32 outCm1,
        bytes32 refundClaim0,
        bytes32 refundClaim1,
        bytes32 auxHash,
        bytes memory encryptedNotes,
        bytes memory zkProof
    ) external shielded returns (uint128) {
        circuit {
            require(poseidon2(0x46545303, domainSep, outStealth0, valOut0, outBlind0) == outCm0);
            require(poseidon2(0x46545303, domainSep, outStealth1, valOut1, outBlind1) == outCm1);
            require(mintedLiquidity == valOut0 + valOut1);
            bind(minLiquidity);
            bind(deadlineMs);
            bind(refundClaim0);
            bind(refundClaim1);
            bind(auxHash);
        }

        require(unlocked == 1, "V2: LOCKED");
        unlocked = 0;
        require(domainSeparator != bytes32(0) && domainSep == domainSeparator, "V2: domain mismatch");
        require(block.timestamp <= deadlineMs, "V2: EXPIRED");
        require(mintedLiquidity > 0 && mintedLiquidity >= minLiquidity, "V2: slippage");
        require(outCm0 != outCm1, "V2: duplicate lp out");
        require(!seenLpNotes[outCm0] && !seenLpNotes[outCm1], "V2: seen lp note");
        require(auxHash == crypto.poseidon2(encryptedNotes), "V2: auxHash mismatch");

        _pullBoundFunding(crypto.poseidon2(abi.encode(uint8(2), outCm0, outCm1, minLiquidity, deadlineMs)));
        uint128 _r0 = reserve0;
        uint128 _r1 = reserve1;
        uint256 bal0 = uint256(IFortSwapVault(vault).poolBalance(this.address, token0));
        uint256 bal1 = uint256(IFortSwapVault(vault).poolBalance(this.address, token1));
        uint256 amount0 = bal0 - uint256(_r0);
        uint256 amount1 = bal1 - uint256(_r1);

        bool feeOn = _mintFee(_r0, _r1);
        uint256 prevSupply = totalSupply;
        uint256 actualLiquidity = _computeMintLiquidity(amount0, amount1, _r0, _r1);
        require(uint256(mintedLiquidity) <= actualLiquidity, "V2: minted exceeds actual");

        if (prevSupply > 0) {
            uint256 req0 = FixedPointMath.mulDivRoundingUp(uint256(mintedLiquidity), uint256(_r0), prevSupply);
            uint256 req1 = FixedPointMath.mulDivRoundingUp(uint256(mintedLiquidity), uint256(_r1), prevSupply);
            uint256 ex0 = amount0 > req0 ? amount0 - req0 : 0;
            uint256 ex1 = amount1 > req1 ? amount1 - req1 : 0;
            if (ex0 > 0) {
                require(refundClaim0 != bytes32(0), "V2: zero refund0");
                require(IFortSwapVault(vault).poolEmitShieldedClaim(token0, refundClaim0, uint128(ex0)), "V2: ref0 failed");
            }
            if (ex1 > 0) {
                require(refundClaim1 != bytes32(0), "V2: zero refund1");
                require(IFortSwapVault(vault).poolEmitShieldedClaim(token1, refundClaim1, uint128(ex1)), "V2: ref1 failed");
            }
            amount0 = req0;
            amount1 = req1;
        }

        totalSupply += uint256(mintedLiquidity);
        seenLpNotes[outCm0] = true;
        seenLpNotes[outCm1] = true;
        lpNotes.insert(outCm0);
        lpNotes.insert(outCm1);

        uint256 newBal0 = uint256(IFortSwapVault(vault).poolBalance(this.address, token0));
        uint256 newBal1 = uint256(IFortSwapVault(vault).poolBalance(this.address, token1));
        _update(newBal0, newBal1, _r0, _r1);
        if (feeOn) {
            kLast = uint256(reserve0) * uint256(reserve1);
        }
        emit ShieldedMintLP(outCm0, outCm1, mintedLiquidity, amount0, amount1, auxHash, encryptedNotes);
        unlocked = 1;
        return mintedLiquidity;
    }

    /// @notice Private 2-in / 2-out shielded LP token transfer inside `lpNotes` (zero wallet addresses).
    function shieldedTransferLP(
        private bytes32 spendSk,
        private bool active1,
        private bytes32 tweak0,
        private bytes32 blind0,
        private uint128 valIn0,
        private merkle20 path0,
        private bytes32 tweak1,
        private bytes32 blind1,
        private uint128 valIn1,
        private merkle20 path1,
        private bytes32 outStealth0,
        private bytes32 outBlind0,
        private uint128 valOut0,
        private bytes32 outStealth1,
        private bytes32 outBlind1,
        private uint128 valOut1,
        bytes32 domainSep,
        bytes32 anchorRoot,
        bytes32 nf0,
        bytes32 nf1,
        bytes32 outCm0,
        bytes32 outCm1,
        bytes32 auxHash,
        bytes memory encryptedNotes,
        bytes memory zkProof
    ) external shielded returns (bool) {
        circuit {
            require_zero_if_inactive(active1, valIn1);
            bytes32 ownerPk = poseidon2(DOM_SPEND_PK, spendSk);

            bytes32 stealth0 = poseidon2(DOM_FRC34_OWNER, ownerPk, tweak0);
            bytes32 cm0 = poseidon2(0x46545303, domainSep, stealth0, valIn0, blind0);
            bytes32 compNf0 = poseidon2(0x46545302, domainSep, spendSk, cm0);
            require(compNf0 == nf0);
            require(merkleRoot(cm0, path0) == anchorRoot);

            bytes32 stealth1 = poseidon2(DOM_FRC34_OWNER, ownerPk, tweak1);
            bytes32 cm1 = poseidon2(0x46545303, domainSep, stealth1, valIn1, blind1);
            bytes32 compNf1 = poseidon2(0x46545302, domainSep, spendSk, cm1);
            require(compNf1 == nf1);
            require_if(active1, merkleRoot(cm1, path1) == anchorRoot);

            require(poseidon2(0x46545303, domainSep, outStealth0, valOut0, outBlind0) == outCm0);
            require(poseidon2(0x46545303, domainSep, outStealth1, valOut1, outBlind1) == outCm1);
            require(compNf0 != compNf1);
            require(valIn0 + valIn1 == valOut0 + valOut1);
            bind(auxHash);
        }

        require(domainSeparator != bytes32(0) && domainSep == domainSeparator, "V2: domain mismatch");
        require(lpNotes.isValidRoot(anchorRoot), "V2: unknown lp root");
        require(nf0 != nf1, "V2: duplicate nf");
        require(outCm0 != outCm1, "V2: duplicate output");
        require(!seenLpNotes[outCm0] && !seenLpNotes[outCm1], "V2: seen lp note");
        require(auxHash == crypto.poseidon2(encryptedNotes), "V2: auxHash mismatch");

        lpNotes.nullify(nf0);
        lpNotes.nullify(nf1);
        seenLpNotes[outCm0] = true;
        seenLpNotes[outCm1] = true;
        lpNotes.insert(outCm0);
        lpNotes.insert(outCm1);
        emit ShieldedTransferLP(nf0, nf1, outCm0, outCm1, auxHash, encryptedNotes);
        return true;
    }

    function _burnStart() internal returns (uint128 _r0, uint128 _r1, bool feeOn, uint256 amount0, uint256 amount1) {
        _r0 = reserve0;
        _r1 = reserve1;
        uint256 bal0 = uint256(IFortSwapVault(vault).poolBalance(this.address, token0));
        uint256 bal1 = uint256(IFortSwapVault(vault).poolBalance(this.address, token1));
        tag40 selfTag = tag40.forSelf(this.address);
        uint256 liquidity = balanceOf[selfTag];
        require(liquidity > 0, "V2: zero burn");
        feeOn = _mintFee(_r0, _r1);
        uint256 _totalSupply = totalSupply;
        amount0 = FixedPointMath.mulDiv(liquidity, bal0, _totalSupply);
        amount1 = FixedPointMath.mulDiv(liquidity, bal1, _totalSupply);
        require(amount0 > 0 && amount1 > 0, "V2: INSUFFICIENT_LIQUIDITY_BURNED");
        balanceOf[selfTag] -= liquidity;
        totalSupply -= liquidity;
        emit Transfer(selfTag, tag40(0), liquidity);
    }

    function _burnFinish(uint128 _r0, uint128 _r1, bool feeOn, uint256 amount0, uint256 amount1, bytes40 to0) internal {
        uint256 newBal0 = uint256(IFortSwapVault(vault).poolBalance(this.address, token0));
        uint256 newBal1 = uint256(IFortSwapVault(vault).poolBalance(this.address, token1));
        _update(newBal0, newBal1, _r0, _r1);
        if (feeOn) {
            kLast = uint256(reserve0) * uint256(reserve1);
        }
        emit Burn(msg.sender, amount0, amount1, to0);
    }

    /// @notice Internal LP burn sending proportional token0 to `to0` and token1 to `to1`
    ///         (distinct recipients are required for Fortitude wallets whose scoped `tag40`s differ per token).
    function _burnTo(bytes40 to0, bytes40 to1) internal returns (uint256 amount0, uint256 amount1) {
        require(to0 != bytes40(0) && to1 != bytes40(0), "V2: zero to");
        (uint128 _r0, uint128 _r1, bool feeOn, uint256 a0, uint256 a1) = _burnStart();
        amount0 = a0;
        amount1 = a1;
        require(IFortSwapVault(vault).poolDisburseDirect(token0, to0, uint128(amount0)), "V2: disburse0 failed");
        require(IFortSwapVault(vault).poolDisburseDirect(token1, to1, uint128(amount1)), "V2: disburse1 failed");
        _burnFinish(_r0, _r1, feeOn, amount0, amount1, to0);
    }

    /// @notice Standard Uniswap V2 public LP burn returning both tokens to a single contract/router `to`.
    ///         For direct wallet redemptions with distinct per-token scoped `tag40`s, use `burnTo(to0, to1)`.
    function burn(address to) external lock returns (uint256 amount0, uint256 amount1) {
        require(to != address(0), "V2: zero to");
        return _burnTo(tag40.forContract(to, token0), tag40.forContract(to, token1));
    }

    /// @notice Fortitude-native public LP burn returning token0 to `to0` and token1 to `to1`
    ///         so wallets with distinct per-contract scoped `tag40`s can receive both tokens safely.
    function burnTo(bytes40 to0, bytes40 to1) external lock returns (uint256 amount0, uint256 amount1) {
        return _burnTo(to0, to1);
    }

    /// @notice Public LP burn disbursing each leg via `poolDisburseToClaim` (raw 32B tag for FRC-20/WFORT,
    ///         or direct token escrow claim for FRC-34Escrow — works seamlessly for mixed FRC-20/FRC-34 pairs).
    function burnToClaims(bytes32 toOrClaim0, bytes32 toOrClaim1) external lock returns (uint256 amount0, uint256 amount1) {
        require(toOrClaim0 != bytes32(0) && toOrClaim1 != bytes32(0), "V2: zero claim");
        (uint128 _r0, uint128 _r1, bool feeOn, uint256 a0, uint256 a1) = _burnStart();
        amount0 = a0;
        amount1 = a1;
        require(IFortSwapVault(vault).poolDisburseToClaim(token0, toOrClaim0, uint128(amount0)), "V2: claim0 failed");
        require(IFortSwapVault(vault).poolDisburseToClaim(token1, toOrClaim1, uint128(amount1)), "V2: claim1 failed");
        _burnFinish(_r0, _r1, feeOn, amount0, amount1, tag40.forContract(toOrClaim0, token0));
    }

    /// @notice FIP-114 Level 2 Shielded LP Burn: STARK-proves ownership of shielded LP shares, enforces
    ///         circuit-bound `amount0Min`, `amount1Min`, and `deadlineMs`, returns shielded change, and
    ///         disburses exact proportional `(amount0, amount1)` to fresh unlinkable shielded claims.
    function shieldedBurnLP(
        private bytes32 spendSk,
        private bool active1,
        private bytes32 tweak0,
        private bytes32 blind0,
        private uint128 valIn0,
        private merkle20 path0,
        private bytes32 tweak1,
        private bytes32 blind1,
        private uint128 valIn1,
        private merkle20 path1,
        private bytes32 changeStealth,
        private bytes32 changeBlind,
        private uint128 valChange,
        bytes32 domainSep,
        bytes32 anchorRoot,
        bytes32 nf0,
        bytes32 nf1,
        bytes32 changeCm,
        uint128 liquidityToBurn,
        uint128 amount0Min,
        uint128 amount1Min,
        uint64 deadlineMs,
        bytes32 claimCommitment0,
        bytes32 claimCommitment1,
        bytes32 auxHash,
        bytes memory encryptedNotes,
        bytes memory zkProof
    ) external shielded returns (uint256 amount0, uint256 amount1) {
        circuit {
            require_zero_if_inactive(active1, valIn1);
            bytes32 ownerPk = poseidon2(DOM_SPEND_PK, spendSk);

            bytes32 stealth0 = poseidon2(DOM_FRC34_OWNER, ownerPk, tweak0);
            bytes32 cm0 = poseidon2(0x46545303, domainSep, stealth0, valIn0, blind0);
            bytes32 compNf0 = poseidon2(0x46545302, domainSep, spendSk, cm0);
            require(compNf0 == nf0);
            require(merkleRoot(cm0, path0) == anchorRoot);

            bytes32 stealth1 = poseidon2(DOM_FRC34_OWNER, ownerPk, tweak1);
            bytes32 cm1 = poseidon2(0x46545303, domainSep, stealth1, valIn1, blind1);
            bytes32 compNf1 = poseidon2(0x46545302, domainSep, spendSk, cm1);
            require(compNf1 == nf1);
            require_if(active1, merkleRoot(cm1, path1) == anchorRoot);

            require(poseidon2(0x46545303, domainSep, changeStealth, valChange, changeBlind) == changeCm);
            require(compNf0 != compNf1);
            require(valIn0 + valIn1 == valChange + liquidityToBurn);
            bind(amount0Min);
            bind(amount1Min);
            bind(deadlineMs);
            bind(claimCommitment0);
            bind(claimCommitment1);
            bind(auxHash);
        }

        require(unlocked == 1, "V2: LOCKED");
        unlocked = 0;
        require(domainSeparator != bytes32(0) && domainSep == domainSeparator, "V2: domain mismatch");
        require(block.timestamp <= deadlineMs, "V2: EXPIRED");
        require(liquidityToBurn > 0, "V2: zero burn");
        require(claimCommitment0 != bytes32(0) && claimCommitment1 != bytes32(0) && claimCommitment0 != claimCommitment1, "V2: invalid claims");
        require(lpNotes.isValidRoot(anchorRoot), "V2: unknown lp root");
        require(nf0 != nf1, "V2: duplicate nf");
        require(!seenLpNotes[changeCm], "V2: seen lp note");
        require(auxHash == crypto.poseidon2(encryptedNotes), "V2: auxHash mismatch");

        uint128 _r0 = reserve0;
        uint128 _r1 = reserve1;
        uint256 bal0 = uint256(IFortSwapVault(vault).poolBalance(this.address, token0));
        uint256 bal1 = uint256(IFortSwapVault(vault).poolBalance(this.address, token1));

        bool feeOn = _mintFee(_r0, _r1);
        uint256 _totalSupply = totalSupply;
        amount0 = FixedPointMath.mulDiv(uint256(liquidityToBurn), bal0, _totalSupply);
        amount1 = FixedPointMath.mulDiv(uint256(liquidityToBurn), bal1, _totalSupply);
        require(amount0 > 0 && amount1 > 0, "V2: INSUFFICIENT_LIQUIDITY_BURNED");
        require(amount0 >= uint256(amount0Min) && amount1 >= uint256(amount1Min), "V2: SLIPPAGE");

        lpNotes.nullify(nf0);
        lpNotes.nullify(nf1);
        seenLpNotes[changeCm] = true;
        lpNotes.insert(changeCm);
        totalSupply -= uint256(liquidityToBurn);

        require(IFortSwapVault(vault).poolEmitShieldedClaim(token0, claimCommitment0, uint128(amount0)), "V2: claim0 failed");
        require(IFortSwapVault(vault).poolEmitShieldedClaim(token1, claimCommitment1, uint128(amount1)), "V2: claim1 failed");

        uint256 newBal0 = uint256(IFortSwapVault(vault).poolBalance(this.address, token0));
        uint256 newBal1 = uint256(IFortSwapVault(vault).poolBalance(this.address, token1));
        _update(newBal0, newBal1, _r0, _r1);
        if (feeOn) {
            kLast = uint256(reserve0) * uint256(reserve1);
        }
        emit ShieldedBurnLP(nf0, nf1, changeCm, liquidityToBurn, amount0, amount1, claimCommitment0, claimCommitment1, auxHash, encryptedNotes);
        unlocked = 1;
    }

    function _finishSwap(bytes32 intentHash, uint128 _r0, uint128 _r1, uint256 amount0Out, uint256 amount1Out)
        internal
        returns (uint256 amount0In, uint256 amount1In)
    {
        _pullBoundFunding(intentHash);
        uint256 bal0 = uint256(IFortSwapVault(vault).poolBalance(this.address, token0));
        uint256 bal1 = uint256(IFortSwapVault(vault).poolBalance(this.address, token1));
        amount0In = bal0 > uint256(_r0) - amount0Out ? bal0 - (uint256(_r0) - amount0Out) : 0;
        amount1In = bal1 > uint256(_r1) - amount1Out ? bal1 - (uint256(_r1) - amount1Out) : 0;
        require(amount0In > 0 || amount1In > 0, "V2: INSUFFICIENT_INPUT_AMOUNT");

        uint256 bal0Adj = bal0 * 1000 - amount0In * 3;
        uint256 bal1Adj = bal1 * 1000 - amount1In * 3;
        (uint256 lhsHi, uint256 lhsLo) = FixedPointMath.mul512(bal0Adj, bal1Adj);
        (uint256 rhsHi, uint256 rhsLo) = FixedPointMath.mul512(uint256(_r0) * 1000, uint256(_r1) * 1000);
        require(lhsHi > rhsHi || (lhsHi == rhsHi && lhsLo >= rhsLo), "V2: K");

        _update(bal0, bal1, _r0, _r1);
    }

    /// @notice Standard Uniswap V2 swap (including flash swaps via IFortSwapV2Callee) enforcing 0.30% k-invariant.
    function swap(uint256 amount0Out, uint256 amount1Out, bytes40 to, bytes memory data) external lock {
        require(amount0Out > 0 || amount1Out > 0, "V2: INSUFFICIENT_OUTPUT_AMOUNT");
        uint128 _r0 = reserve0;
        uint128 _r1 = reserve1;
        require(amount0Out < uint256(_r0) && amount1Out < uint256(_r1), "V2: INSUFFICIENT_LIQUIDITY");
        address toAddr = address(to);
        require(toAddr != token0 && toAddr != token1 && to != bytes40(0), "V2: INVALID_TO");

        if (amount0Out > 0 && amount1Out > 0) {
            require(
                IFortSwapVault(vault).poolDisburseDirect(token0, tag40.forContract(toAddr, token0), uint128(amount0Out)),
                "V2: out0 failed"
            );
            require(
                IFortSwapVault(vault).poolDisburseDirect(token1, tag40.forContract(toAddr, token1), uint128(amount1Out)),
                "V2: out1 failed"
            );
        } else {
            if (amount0Out > 0) {
                require(IFortSwapVault(vault).poolDisburseDirect(token0, to, uint128(amount0Out)), "V2: out0 failed");
            }
            if (amount1Out > 0) {
                require(IFortSwapVault(vault).poolDisburseDirect(token1, to, uint128(amount1Out)), "V2: out1 failed");
            }
        }
        if (data.length > 0) {
            IFortSwapV2Callee(toAddr).fortswapV2Call(bytes40(msg.sender), amount0Out, amount1Out, data);
        }

        bytes32 ih = crypto.poseidon2(abi.encode(uint8(3), amount0Out, amount1Out, bytes32(to)));
        (uint256 amount0In, uint256 amount1In) = _finishSwap(ih, _r0, _r1, amount0Out, amount1Out);
        emit Swap(msg.sender, amount0In, amount1In, amount0Out, amount1Out, to);
    }

    /// @notice Shielded Uniswap V2 swap: consumes intent-bound input credited via `ShieldedAssetVault.shieldedFundPool`
    ///         (or atomic router credit) and emits exact swap proceeds into unlinkable shielded Vault claim commitments.
    function swapToShieldedClaim(
        uint256 amount0Out,
        uint256 amount1Out,
        bytes32 claimCommitment0,
        bytes32 claimCommitment1
    ) external lock {
        require(amount0Out > 0 || amount1Out > 0, "V2: INSUFFICIENT_OUTPUT_AMOUNT");
        uint128 _r0 = reserve0;
        uint128 _r1 = reserve1;
        require(amount0Out < uint256(_r0) && amount1Out < uint256(_r1), "V2: INSUFFICIENT_LIQUIDITY");

        if (amount0Out > 0) {
            require(IFortSwapVault(vault).poolEmitShieldedClaim(token0, claimCommitment0, uint128(amount0Out)), "V2: claim0 failed");
        }
        if (amount1Out > 0) {
            require(IFortSwapVault(vault).poolEmitShieldedClaim(token1, claimCommitment1, uint128(amount1Out)), "V2: claim1 failed");
        }

        bytes32 ih = crypto.poseidon2(abi.encode(uint8(4), amount0Out, amount1Out, claimCommitment0, claimCommitment1));
        (uint256 amount0In, uint256 amount1In) = _finishSwap(ih, _r0, _r1, amount0Out, amount1Out);
        emit ShieldedSwap(amount0In, amount1In, amount0Out, amount1Out, claimCommitment0, claimCommitment1);
    }

    /// @notice Shorter exit swap: disburses output directly into a token-level FRC-34 escrow claim
    ///         (or raw 32-byte FRC-20 tag) via `poolDisburseToClaim`, skipping intermediate Vault notes.
    function swapToTokenClaim(
        uint256 out0,
        uint256 out1,
        bytes32 claim0,
        bytes32 claim1
    ) external lock {
        require(out0 > 0 || out1 > 0, "V2: INSUFFICIENT_OUTPUT_AMOUNT");
        uint128 _r0 = reserve0;
        uint128 _r1 = reserve1;
        require(out0 < uint256(_r0) && out1 < uint256(_r1), "V2: INSUFFICIENT_LIQUIDITY");

        if (out0 > 0) {
            require(IFortSwapVault(vault).poolDisburseToClaim(token0, claim0, uint128(out0)), "V2: tclaim0 failed");
        }
        if (out1 > 0) {
            require(IFortSwapVault(vault).poolDisburseToClaim(token1, claim1, uint128(out1)), "V2: tclaim1 failed");
        }

        bytes32 ih = crypto.poseidon2(abi.encode(uint8(5), out0, out1, claim0, claim1));
        (uint256 amount0In, uint256 amount1In) = _finishSwap(ih, _r0, _r1, out0, out1);
        emit ShieldedSwap(amount0In, amount1In, out0, out1, claim0, claim1);
    }

    function sync() external lock {
        uint256 bal0 = uint256(IFortSwapVault(vault).poolBalance(this.address, token0));
        uint256 bal1 = uint256(IFortSwapVault(vault).poolBalance(this.address, token1));
        _update(bal0, bal1, reserve0, reserve1);
    }
}
