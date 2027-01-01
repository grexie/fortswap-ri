// SPDX-License-Identifier: MIT
pragma forlica ^0.9.0;

import "./IFRC20.for";

/// @title IWFORT — Immutable Wrapped Native Shielded FORT (FIP-115 Custody Wrapper, tag40-native)
/// @notice Wraps native shielded FORT (18 decimals, 10^-18 base units) inside a single immutable,
///         admin-free FRC-20 contract implementing `IFRC20` (`0x4b0d7034`), `IFRC20Push` (`0x5c766278`),
///         and `IFRC2634ScopedPermit` (`0x3d5937a6`).
///
///         FIP-115 invariants:
///         - `deposit` and `depositAndCall` MUST be invoked at top-level with disclosed native FORT
///           (`custody.accept()`).
///         - `withdraw` and `withdrawFrom` burn WFORT and emit a fresh shielded FORT note via
///           `custody.emitSealedOutput(amount, sealedEnvelope)` where `sealedEnvelope` MUST follow
///           the canonical 1,813-byte fixed FIP-115 / FIP-118 (`ML-KEM-1024`) wire layout:
///             `[0..32]     stealth_pk_hash` (32 bytes, canonical KoalaBear digest)
///             `[32..64]    blinding`        (32 bytes)
///             `[64..65]    kem_alg`         (1 byte, `0x02` = ML-KEM-1024)
///             `[65..1633]  kem_ciphertext`  (1,568 bytes, ML-KEM-1024 ciphertext)
///             `[1633..1637] ephemeral_tag`  (4 bytes)
///             `[1637..1669] mac`            (32 bytes, SHA3-256 note MAC)
///             `[1669..1813] ciphertext`     (144 bytes, SHAKE256-CTR encrypted note plaintext)
///         - Solvency invariant: `custody.balances().reserved == 0 && custody.balances().total >= totalSupply && custody.balances().free >= totalSupply`
///           at every state transition (tolerant of accidental pre-deploy funding or validator tips).
interface IWFORT is IFRC20 {
    event Deposit(tag40 indexed depositor, tag40 indexed recipient, uint128 amount);
    event Withdrawal(tag40 indexed owner, uint128 amount, bytes32 indexed noteCommitment);

    /// @notice Top-level only. Accepts disclosed native FORT via `custody.accept()` and mints WFORT to `recipient`.
    function deposit(tag40 recipient) external payable returns (uint128);

    /// @notice Top-level only. Wraps disclosed native FORT directly to `receiver` and invokes
    ///         `IFRC20Receiver(receiver).onFRC20Received(bytes40(msg.sender), amount, data)` in the same tx.
    function depositAndCall(address receiver, bytes memory data) external payable returns (uint128);

    /// @notice Burns `amount` WFORT from `msg.sender` and emits a sealed native FORT note.
    function withdraw(uint128 amount, bytes memory sealedEnvelope) external returns (bytes32 noteCommitment);

    /// @notice Burns `amount` WFORT from `owner` (using allowance) and emits a sealed native FORT note.
    function withdrawFrom(tag40 owner, uint128 amount, bytes memory sealedEnvelope) external returns (bytes32 noteCommitment);

    /// @notice Returns `(hostCustodyTotal, wfortTotalSupply)` satisfying `custodyBalance >= totalSupply`.
    function backing() external view returns (uint128 custodyBalance, uint128 totalSupply);
}
