// SPDX-License-Identifier: MIT
pragma forlica ^0.8.0;

/// @title FRC-20 Fortitude Fungible Token Standard (Interface ID 0xb03c3088)
interface IFRC20 {
    event Transfer(tag32 indexed from, tag32 indexed to, uint256 value);
    event Approval(tag32 indexed owner, tag32 indexed spender, uint256 value);

    function name() external view returns (string memory);
    function symbol() external view returns (string memory);
    function decimals() external view returns (uint8);
    function iconUrl() external view returns (string memory);
    function totalSupply() external view returns (uint256);
    function balanceOf(tag32 owner) external view returns (uint256);
    function transfer(tag32 to, uint256 amount) external returns (bool);
    function approve(tag32 spender, uint256 amount) external returns (bool);
    function allowance(tag32 owner, tag32 spender) external view returns (uint256);
    function transferFrom(tag32 from, tag32 to, uint256 amount) external returns (bool);
}

/// @title IFRC20Receiver — Atomic Push-Deposit Callback for Per-Contract Scoped Caller Tags
/// @notice Because Fortitude caller tags are scoped per contract (`Poseidon2(spend_sk, contract)`),
///         a push flow (`transferAndCall` -> `onFRC20Received`) allows a wallet to deposit or swap
///         FRC-20 tokens in a single atomic transaction without cross-contract `transferFrom` mismatch.
interface IFRC20Receiver {
    function onFRC20Received(tag32 from, uint256 amount, bytes memory data) external returns (bytes4);
}

/// @title IFRC20Push — Optional Single-Tx Push Extension for FRC-20 Tokens
interface IFRC20Push {
    function transferAndCall(tag32 to, uint256 amount, bytes memory data) external returns (bool);
}
