// SPDX-License-Identifier: MIT
pragma forlica ^0.9.0;

/// @title FRC-20 Fortitude Fungible Token Standard (tag40-native, Interface ID 0x4b0d7034)
interface IFRC20 {
    event Transfer(tag40 indexed from, tag40 indexed to, uint256 value);
    event Approval(tag40 indexed owner, tag40 indexed spender, uint256 value);

    function name() external view returns (string memory);
    function symbol() external view returns (string memory);
    function decimals() external view returns (uint8);
    function iconUrl() external view returns (string memory);
    function totalSupply() external view returns (uint256);
    function balanceOf(tag40 owner) external view returns (uint256);
    function transfer(tag40 to, uint256 amount) external returns (bool);
    function approve(tag40 spender, uint256 amount) external returns (bool);
    function allowance(tag40 owner, tag40 spender) external view returns (uint256);
    function transferFrom(tag40 from, tag40 to, uint256 amount) external returns (bool);
}

/// @title IFRC20Receiver — Atomic Push-Deposit Callback for Per-Contract Scoped Caller Tags (0xad537fe0)
/// @notice `from` is passed as `bytes40` because it is a `tag40` checksummed for the calling
///         token contract, not for the receiver contract.
interface IFRC20Receiver {
    function onFRC20Received(bytes40 from, uint256 amount, bytes memory data) external returns (bytes4);
}

/// @title IFRC20Push — Single-Transaction Push Extension for FRC-20 Tokens (0x5c766278)
/// @notice `to` is the target receiver contract's canonical 32-byte `address` (`fort1...`).
interface IFRC20Push {
    function transferAndCall(address to, uint256 amount, bytes memory data) external returns (bool);
}
