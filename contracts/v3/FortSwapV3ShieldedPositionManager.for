// SPDX-License-Identifier: MIT
pragma forlica ^0.9.0;

import "../interfaces/IFRC165.for";
import "../interfaces/IFortSwapV3.for";

/// @title FortSwapV3ShieldedPositionManager — FIP-114 Level 2 Shielded V3 Concentrated Position Manager
/// @notice Unified privacy layer across ALL FortSwap V3 pools (analogous to Uniswap V3 NonfungiblePositionManager,
///         upgraded to zero-address-exposure KoalaBear Poseidon2 STARK position commitments):
///         - Position ownership is committed as:
///             `positionCommitment = Poseidon2(0x46545304, domainSep, ownerPk, rangeHash, positionSalt)`
///           where `rangeHash = crypto.poseidon2(abi.encode(pool, tickLower, tickUpper))`.
///         - Every mint, burn, and fee collection consumes a unique replay-protected nullifier
///           `actionNf = Poseidon2(0x46545302, domainSep, spendSk, positionCommitment, actionNonce)`.
///         - Never imports `solid:chain-ctx/context::caller-tag` — ZERO LP wallet addresses ever appear on-chain!
contract FortSwapV3ShieldedPositionManager is IFRC165 {
    bytes32 public genesisHash;
    bytes32 public domainSeparator;
    mapping(bytes32 => bool) public isActionNullified;

    event ShieldedV3Mint(address indexed pool, bytes32 indexed positionCommitment, bytes32 indexed actionNf, int32 tickLower, int32 tickUpper, uint128 liquidity, uint256 amount0, uint256 amount1);
    event ShieldedV3Burn(address indexed pool, bytes32 indexed positionCommitment, bytes32 indexed actionNf, int32 tickLower, int32 tickUpper, uint128 liquidity, uint256 amount0, uint256 amount1);
    event ShieldedV3Collect(address indexed pool, bytes32 indexed positionCommitment, bytes32 indexed actionNf, bytes32 claimCommitment0, bytes32 claimCommitment1, uint128 amount0, uint128 amount1);

    constructor(uint64 _chainId, bytes32 _genesisHash) {
        require(_chainId > 0, "V3PM: zero chainId");
        require(_genesisHash != bytes32(0), "V3PM: zero genesisHash");
        genesisHash = _genesisHash;
        bytes32 baseDom = crypto.poseidon2Compress(
            crypto.poseidon2(this.address),
            crypto.poseidon2(_chainId)
        );
        domainSeparator = crypto.poseidon2Compress(baseDom, crypto.poseidon2(_genesisHash));
    }

    function shieldedMint(
        private bytes32 spendSk,
        private bytes32 positionSalt,
        private bytes32 actionNonce,
        bytes32 domainSep,
        bytes32 rangeHash,
        bytes32 positionCommitment,
        bytes32 actionNf,
        uint128 liquidity,
        uint64 deadlineMs,
        bytes memory rangeData,
        bytes memory zkProof
    ) external shielded returns (uint256 amount0, uint256 amount1) {
        circuit {
            bytes32 ownerPk = poseidon2(DOM_SPEND_PK, spendSk);
            require(poseidon2(0x46545304, domainSep, ownerPk, rangeHash, positionSalt) == positionCommitment);
            require(poseidon2(0x46545302, domainSep, spendSk, positionCommitment, actionNonce) == actionNf);
            bind(liquidity);
            bind(deadlineMs);
        }

        require(domainSeparator != bytes32(0) && domainSep == domainSeparator, "V3PM: domain mismatch");
        require(block.timestamp <= deadlineMs, "V3PM: expired");
        require(rangeData.length == 40 && rangeHash == crypto.poseidon2(rangeData), "V3PM: rangeHash");
        (address pool, int32 tickLower, int32 tickUpper) = abi.decode(rangeData, (address, int32, int32));
        require(!isActionNullified[actionNf], "V3PM: nf used");
        isActionNullified[actionNf] = true;

        (amount0, amount1) = IFortSwapV3Pool(pool).mint(positionCommitment, tickLower, tickUpper, liquidity, deadlineMs);
        emit ShieldedV3Mint(pool, positionCommitment, actionNf, tickLower, tickUpper, liquidity, amount0, amount1);
    }

    function shieldedBurn(
        private bytes32 spendSk,
        private bytes32 positionSalt,
        private bytes32 actionNonce,
        bytes32 domainSep,
        bytes32 rangeHash,
        bytes32 positionCommitment,
        bytes32 actionNf,
        uint128 liquidity,
        uint128 amount0Min,
        uint128 amount1Min,
        uint64 deadlineMs,
        bytes memory rangeData,
        bytes memory zkProof
    ) external shielded returns (uint256 amount0, uint256 amount1) {
        circuit {
            bytes32 ownerPk = poseidon2(DOM_SPEND_PK, spendSk);
            require(poseidon2(0x46545304, domainSep, ownerPk, rangeHash, positionSalt) == positionCommitment);
            require(poseidon2(0x46545302, domainSep, spendSk, positionCommitment, actionNonce) == actionNf);
            bind(liquidity);
            bind(amount0Min);
            bind(amount1Min);
            bind(deadlineMs);
        }

        require(domainSeparator != bytes32(0) && domainSep == domainSeparator, "V3PM: domain mismatch");
        require(block.timestamp <= deadlineMs, "V3PM: expired");
        require(rangeData.length == 40 && rangeHash == crypto.poseidon2(rangeData), "V3PM: rangeHash");
        (address pool, int32 tickLower, int32 tickUpper) = abi.decode(rangeData, (address, int32, int32));
        require(!isActionNullified[actionNf], "V3PM: nf used");
        isActionNullified[actionNf] = true;

        (amount0, amount1) = IFortSwapV3Pool(pool).burn(positionCommitment, tickLower, tickUpper, liquidity, deadlineMs);
        require(amount0 >= uint256(amount0Min) && amount1 >= uint256(amount1Min), "V3PM: slippage");
        emit ShieldedV3Burn(pool, positionCommitment, actionNf, tickLower, tickUpper, liquidity, amount0, amount1);
    }

    function shieldedCollect(
        private bytes32 spendSk,
        private bytes32 positionSalt,
        private bytes32 actionNonce,
        bytes32 domainSep,
        bytes32 rangeHash,
        bytes32 positionCommitment,
        bytes32 actionNf,
        bytes32 claimCommitment0,
        bytes32 claimCommitment1,
        uint128 amount0Requested,
        uint128 amount1Requested,
        uint64 deadlineMs,
        bytes memory rangeData,
        bytes memory zkProof
    ) external shielded returns (uint128 amount0, uint128 amount1) {
        circuit {
            bytes32 ownerPk = poseidon2(DOM_SPEND_PK, spendSk);
            require(poseidon2(0x46545304, domainSep, ownerPk, rangeHash, positionSalt) == positionCommitment);
            require(poseidon2(0x46545302, domainSep, spendSk, positionCommitment, actionNonce) == actionNf);
            bind(claimCommitment0);
            bind(claimCommitment1);
            bind(amount0Requested);
            bind(amount1Requested);
            bind(deadlineMs);
        }

        require(domainSeparator != bytes32(0) && domainSep == domainSeparator, "V3PM: domain mismatch");
        require(block.timestamp <= deadlineMs, "V3PM: expired");
        require(rangeData.length == 40 && rangeHash == crypto.poseidon2(rangeData), "V3PM: rangeHash");
        (address pool, int32 tickLower, int32 tickUpper) = abi.decode(rangeData, (address, int32, int32));
        require(!isActionNullified[actionNf], "V3PM: nf used");
        isActionNullified[actionNf] = true;

        (amount0, amount1) = IFortSwapV3Pool(pool).collectToShieldedClaim(
            positionCommitment,
            tickLower,
            tickUpper,
            amount0Requested,
            amount1Requested,
            claimCommitment0,
            claimCommitment1,
            deadlineMs
        );
        emit ShieldedV3Collect(pool, positionCommitment, actionNf, claimCommitment0, claimCommitment1, amount0, amount1);
    }
}
