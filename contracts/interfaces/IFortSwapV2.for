// SPDX-License-Identifier: MIT
pragma forlica ^0.9.0;

interface IFortSwapV2Callee {
    function fortswapV2Call(bytes40 sender, uint256 amount0, uint256 amount1, bytes memory data) external;
}

interface IFortSwapV2Pair {
    function factory() external view returns (address);
    function vault() external view returns (address);
    function token0() external view returns (address);
    function token1() external view returns (address);
    function getReserves() external view returns (uint128 reserve0, uint128 reserve1, uint64 blockTimestampLast);
    function price0CumulativeLast() external view returns (uint256);
    function price1CumulativeLast() external view returns (uint256);
    function kLast() external view returns (uint256);
    function totalSupply() external view returns (uint256);
    function balanceOf(tag40 owner) external view returns (uint256);
    function lpMerkleRoot() external view returns (bytes32);

    function mint(tag40 to) external returns (uint256 liquidity);
    function burn(address to) external returns (uint256 amount0, uint256 amount1);
    function burnTo(bytes40 to0, bytes40 to1) external returns (uint256 amount0, uint256 amount1);
    function burnToClaims(bytes32 toOrClaim0, bytes32 toOrClaim1) external returns (uint256 amount0, uint256 amount1);
    function swap(uint256 amount0Out, uint256 amount1Out, bytes40 to, bytes memory data) external;
    function swapToShieldedClaim(uint256 amount0Out, uint256 amount1Out, bytes32 claimCommitment0, bytes32 claimCommitment1) external;
    function swapToTokenClaim(uint256 out0, uint256 out1, bytes32 claim0, bytes32 claim1) external;
    function sync() external;
}

/// @title IFortSwapV2FeeReceiver — Explicit Opt-In Hook for Protocol Fee Receiver Contracts
/// @notice Prevents `FortSwapV2Factory.setFeeTo` from accidentally setting an EOA tag (which differs
///         across cloned pairs due to Fortitude's contract-scoped caller tags and would strand fees).
interface IFortSwapV2FeeReceiver {
    function acceptsFortSwapV2Fee() external view returns (bool);
}

interface IFortSwapV2Factory {
    function feeTo() external view returns (address);
    function feeToSetter() external view returns (tag40);
    function vault() external view returns (address);
    function pairImplementation() external view returns (address);
    function chainId() external view returns (uint64);
    function genesisHash() external view returns (bytes32);
    function getPair(address tokenA, address tokenB) external view returns (address);
    function allPairsLength() external view returns (uint64);
    function createPair(address tokenA, address tokenB) external returns (address pair);
}
