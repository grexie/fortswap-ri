// SPDX-License-Identifier: MIT
pragma forlica ^0.9.0;

import "../interfaces/IFRC165.for";
import "../interfaces/IFortSwapV3.for";

/// @title FortSwapV3Factory — Permissionless FORTCLN1 Factory for Shielded Uniswap V3 Pools
/// @notice Fee tiers are denominated in hundredths of a basis point (millionths / pips, denominator 1_000_000):
///         - 100   = 1 bp   (0.01%), tickSpacing = 1
///         - 500   = 5 bps  (0.05%), tickSpacing = 10
///         - 3000  = 30 bps (0.30%), tickSpacing = 60
///         - 10000 = 100 bps (1.00%), tickSpacing = 200
///         Native FORT pairs MUST use immutable `WFORT` (raw `address(0)` is rejected).
contract FortSwapV3Factory is IFortSwapV3Factory, IFRC165 {
    tag40 public owner;
    address public vault;
    address public poolImplementation;
    uint64 public chainId;

    mapping(uint32 => int32) public feeAmountTickSpacing;
    mapping(address => mapping(address => mapping(uint32 => address))) public getPool;

    event FeeAmountEnabled(uint32 indexed fee, int32 indexed tickSpacing);
    event PoolCreated(address indexed token0, address indexed token1, uint32 indexed fee, int32 tickSpacing, address pool);

    constructor(tag40 _owner, address _vault, address _poolImplementation, uint64 _chainId) {
        require(_owner != tag40(0), "V3F: zero owner");
        require(_vault != address(0), "V3F: zero vault");
        require(_poolImplementation != address(0), "V3F: zero impl");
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

    function createPool(address tokenA, address tokenB, uint32 fee) external returns (address pool) {
        require(tokenA != tokenB, "V3F: identical");
        int32 spacing = feeAmountTickSpacing[fee];
        require(spacing > 0, "V3F: fee not enabled");
        address t0;
        address t1;
        if (uint256(tokenA) < uint256(tokenB)) {
            t0 = tokenA;
            t1 = tokenB;
        } else {
            t0 = tokenB;
            t1 = tokenA;
        }
        require(t0 != address(0) && t1 != address(0), "V3F: USE_WFORT_FOR_NATIVE");
        require(getPool[t0][t1][fee] == address(0), "V3F: pool exists");

        bytes32 salt = sha3(abi.encode(t0, t1, fee));
        bytes memory initPayload = bytes.concat(hex"00000000", abi.encode(vault, t0, t1, fee, spacing, chainId));
        pool = cloneContract(poolImplementation, salt, initPayload);

        getPool[t0][t1][fee] = pool;
        getPool[t1][t0][fee] = pool;
        emit PoolCreated(t0, t1, fee, spacing, pool);
    }
}
