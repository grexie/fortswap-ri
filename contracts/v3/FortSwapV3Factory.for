// SPDX-License-Identifier: MIT
pragma forlica ^0.8.0;

import "../interfaces/IFRC165.for";
import "../interfaces/IFortSwapV3.for";

/// @title FortSwapV3Factory — Permissionless FORTCLN1 Factory for Shielded Uniswap V3 Pools
/// @notice Fee tiers are denominated in hundredths of a basis point (millionths / pips, denominator 1_000_000):
///         - 100   = 1 bp   (0.01%), tickSpacing = 1
///         - 500   = 5 bps  (0.05%), tickSpacing = 10
///         - 3000  = 30 bps (0.30%), tickSpacing = 60
///         - 10000 = 100 bps (1.00%), tickSpacing = 200
///         Native FORT pairs MUST use immutable `WFORT` (raw `tag32(0)` is rejected).
contract FortSwapV3Factory is IFortSwapV3Factory, IFRC165 {
    tag32 public owner;
    tag32 public vault;
    tag32 public poolImplementation;
    uint64 public chainId;

    mapping(uint32 => int32) public feeAmountTickSpacing;
    mapping(tag32 => mapping(tag32 => mapping(uint32 => tag32))) public getPool;

    event FeeAmountEnabled(uint32 indexed fee, int32 indexed tickSpacing);
    event PoolCreated(tag32 indexed token0, tag32 indexed token1, uint32 indexed fee, int32 tickSpacing, tag32 pool);

    constructor(tag32 _owner, tag32 _vault, tag32 _poolImplementation, uint64 _chainId) {
        require(_owner != tag32(0), "V3F: zero owner");
        require(_vault != tag32(0), "V3F: zero vault");
        require(_poolImplementation != tag32(0), "V3F: zero impl");
        require(_chainId > 0, "V3F: zero chainId");
        owner = _owner;
        vault = _vault;
        poolImplementation = _poolImplementation;
        chainId = _chainId;

        feeAmountTickSpacing[100] = 1;
        feeAmountTickSpacing[500] = 10;
        feeAmountTickSpacing[3000] = 60;
        feeAmountTickSpacing[10000] = 200;
    }

    function enableFeeAmount(uint32 fee, int32 tickSpacing) external {
        require(msg.sender == owner, "V3F: only owner");
        require(fee > 0 && fee < 1000000, "V3F: bad fee");
        require(tickSpacing > 0 && tickSpacing < 16384, "V3F: bad spacing");
        require(feeAmountTickSpacing[fee] == 0, "V3F: already enabled");
        feeAmountTickSpacing[fee] = tickSpacing;
        emit FeeAmountEnabled(fee, tickSpacing);
    }

    function createPool(tag32 tokenA, tag32 tokenB, uint32 fee) external returns (tag32 pool) {
        require(tokenA != tokenB, "V3F: identical");
        int32 spacing = feeAmountTickSpacing[fee];
        require(spacing > 0, "V3F: fee not enabled");
        tag32 t0;
        tag32 t1;
        if (uint256(tokenA) < uint256(tokenB)) {
            t0 = tokenA;
            t1 = tokenB;
        } else {
            t0 = tokenB;
            t1 = tokenA;
        }
        require(t0 != tag32(0) && t1 != tag32(0), "V3F: USE_WFORT_FOR_NATIVE");
        require(getPool[t0][t1][fee] == tag32(0), "V3F: pool exists");

        bytes32 salt = sha3(abi.encode(t0, t1, fee));
        bytes memory initPayload = bytes.concat(hex"00000000", abi.encode(vault, t0, t1, fee, spacing, chainId));
        pool = cloneContract(poolImplementation, salt, initPayload);

        getPool[t0][t1][fee] = pool;
        getPool[t1][t0][fee] = pool;
        emit PoolCreated(t0, t1, fee, spacing, pool);
    }
}
