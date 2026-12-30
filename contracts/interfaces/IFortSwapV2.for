// SPDX-License-Identifier: MIT
pragma forlica ^0.8.0;

interface IFortSwapV2Callee {
    function fortswapV2Call(tag32 sender, uint256 amount0, uint256 amount1, bytes memory data) external;
}

interface IFortSwapV2Pair {
    function factory() external view returns (tag32);
    function vault() external view returns (tag32);
    function token0() external view returns (tag32);
    function token1() external view returns (tag32);
    function getReserves() external view returns (uint128 reserve0, uint128 reserve1, uint64 blockTimestampLast);
    function price0CumulativeLast() external view returns (uint256);
    function price1CumulativeLast() external view returns (uint256);
    function kLast() external view returns (uint256);
    function totalSupply() external view returns (uint256);
    function balanceOf(tag32 owner) external view returns (uint256);
    function lpMerkleRoot() external view returns (bytes32);

    function mint(tag32 to) external returns (uint256 liquidity);
    function burn(tag32 to) external returns (uint256 amount0, uint256 amount1);
    function burnTo(tag32 to0, tag32 to1) external returns (uint256 amount0, uint256 amount1);
    function burnToClaims(bytes32 toOrClaim0, bytes32 toOrClaim1) external returns (uint256 amount0, uint256 amount1);
    function swap(uint256 amount0Out, uint256 amount1Out, tag32 to, bytes memory data) external;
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
    function feeTo() external view returns (tag32);
    function feeToSetter() external view returns (tag32);
    function vault() external view returns (tag32);
    function pairImplementation() external view returns (tag32);
    function chainId() external view returns (uint64);
    function genesisHash() external view returns (bytes32);
    function getPair(tag32 tokenA, tag32 tokenB) external view returns (tag32);
    function allPairsLength() external view returns (uint64);
    function createPair(tag32 tokenA, tag32 tokenB) external returns (tag32 pair);
}
