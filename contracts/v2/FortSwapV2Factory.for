// SPDX-License-Identifier: MIT
pragma forlica ^0.9.0;

import "../interfaces/IFRC165.for";
import "../interfaces/IFortSwapV2.for";

/// @title FortSwapV2Factory — Permissionless FORTCLN1 Factory for Shielded Uniswap V2 Pairs
/// @notice Clones `FortSwapV2Pair` for ANY ordered (FRC-20 / WFORT / FRC-34) token pair
///         using Fortitude Protocol V12 `cloneContract` (zero bytecode re-upload, creator-only 0x00000000 init).
///         Native FORT pairs MUST use immutable `WFORT` (raw `address(0)` is rejected).
contract FortSwapV2Factory is IFortSwapV2Factory, IFRC165 {
    address public feeTo;
    tag40 public feeToSetter;
    address public vault;
    address public pairImplementation;
    uint64 public chainId;
    bytes32 public genesisHash;

    mapping(address => mapping(address => address)) public getPair;
    address[] public allPairs;

    event PairCreated(address indexed token0, address indexed token1, address pair, uint64 pairCount);

    constructor(tag40 _feeToSetter, address _vault, address _pairImplementation, uint64 _chainId, bytes32 _genesisHash) {
        require(_feeToSetter != tag40(0), "V2F: zero setter");
        require(_vault != address(0), "V2F: zero vault");
        require(_pairImplementation != address(0), "V2F: zero impl");
        require(_chainId > 0, "V2F: zero chainId");
        require(_genesisHash != bytes32(0), "V2F: zero genesisHash");
        feeToSetter = _feeToSetter;
        vault = _vault;
        pairImplementation = _pairImplementation;
        chainId = _chainId;
        genesisHash = _genesisHash;
    }

    function allPairsLength() external view returns (uint64) {
        return uint64(allPairs.length);
    }

    function createPair(address tokenA, address tokenB) external returns (address pair) {
        require(tokenA != tokenB, "V2F: IDENTICAL_ADDRESSES");
        address t0;
        address t1;
        if (uint256(tokenA) < uint256(tokenB)) {
            t0 = tokenA;
            t1 = tokenB;
        } else {
            t0 = tokenB;
            t1 = tokenA;
        }
        require(t0 != address(0) && t1 != address(0), "V2F: USE_WFORT_FOR_NATIVE");
        require(getPair[t0][t1] == address(0), "V2F: PAIR_EXISTS");

        bytes32 salt = sha3(abi.encode(t0, t1));
        bytes memory initPayload = bytes.concat(hex"00000000", abi.encode(vault, t0, t1, chainId, genesisHash));
        pair = cloneContract(pairImplementation, salt, initPayload);

        getPair[t0][t1] = pair;
        getPair[t1][t0] = pair;
        allPairs.push(pair);
        emit PairCreated(t0, t1, pair, uint64(allPairs.length));
    }

    function setFeeTo(address _feeTo) external {
        require(msg.sender == feeToSetter, "V2F: FORBIDDEN");
        if (_feeTo != address(0)) {
            bool optedIn = false;
            try IFortSwapV2FeeReceiver(_feeTo).acceptsFortSwapV2Fee() returns (bool ok) {
                optedIn = ok;
            } catch {}
            require(optedIn, "V2F: feeTo must opt in");
        }
        feeTo = _feeTo;
    }

    function setFeeToSetter(tag40 _feeToSetter) external {
        require(msg.sender == feeToSetter, "V2F: FORBIDDEN");
        require(_feeToSetter != tag40(0), "V2F: zero setter");
        feeToSetter = _feeToSetter;
    }
}
