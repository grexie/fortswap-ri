// SPDX-License-Identifier: MIT
pragma forlica ^0.9.0;

import "../interfaces/IFRC165.for";
import "../interfaces/IFRC20.for";
import "../interfaces/IFRC2634ScopedPermit.for";
import "../interfaces/IWFORT.for";

/// @title WFORT — Immutable Wrapped Native Fortitude (`FIP-115` Custody + `IFRC20Push` + `IFRC2634ScopedPermit`)
/// @notice Keeps native FORT custody backed inside WFORT (`custody.balances().total >= totalSupply`):
///         - No admin, no proxy, no `receive()` (unsolicited plain FORT sends revert).
///         - Top-level `deposit(recipient)` and `depositAndCall(receiver, data)` wrap disclosed native FORT
///           via `custody.accept()`.
///         - `withdraw(amount, sealedEnvelope)` and `withdrawFrom(owner, amount, sealedEnvelope)` burn WFORT
///           and emit a CSPRNG off-chain-sealed native FORT note via `custody.emitSealedOutput(amount, sealedEnvelope)`
///           with canonical 1,813-byte layout (`ML-KEM-1024`) and replay protection on both envelope hash and note commitment.
///         - Directly inherits `IFRC20` alongside `IWFORT`, `IFRC20Push`, and `IFRC2634ScopedPermit` so
///           `supportsInterface(0x4b0d7034)` returns `true` for wallets and explorers.
contract WFORT is IFRC20, IWFORT, IFRC20Push, IFRC2634ScopedPermit, IFRC165 {
    bytes4 private constant FRC20_RECEIVER_OK = bytes4(0x150b7a02);
    uint256 private constant SEALED_ENVELOPE_BYTES = 1813;

    string public name;
    string public symbol;
    uint8 public decimals;
    string public iconUrl;
    uint256 public totalSupply;

    uint64 public chainId;
    bytes32 public genesisHash;
    bytes32 public domainSeparator;

    mapping(tag40 => uint256) private balances;
    mapping(tag40 => mapping(tag40 => uint256)) private allowances;
    mapping(bytes32 => bool) private usedPermitNullifiers;
    mapping(bytes32 => bool) public usedEnvelopeHash;
    mapping(bytes32 => bool) public usedPayoutCommitment;

    constructor(uint64 _chainId, bytes32 _genesisHash) {
        require(_chainId > 0, "WFORT: zero chainId");
        require(_genesisHash != bytes32(0), "WFORT: zero genesisHash");
        name = "Wrapped Fortitude";
        symbol = "WFORT";
        decimals = 18;
        iconUrl = "https://grexie.com/brands/fortitude.png";
        chainId = _chainId;
        genesisHash = _genesisHash;
        bytes32 genDigest = crypto.poseidon2(_genesisHash);
        bytes32 baseDom = crypto.poseidon2Compress(
            crypto.poseidon2(this.address),
            crypto.poseidon2(_chainId)
        );
        domainSeparator = crypto.poseidon2Compress(baseDom, genDigest);
    }

    function balanceOf(tag40 account) external view returns (uint256) {
        return balances[account];
    }

    function allowance(tag40 owner, tag40 spender) external view returns (uint256) {
        return allowances[owner][spender];
    }

    function isPermitNullified(bytes32 permitNf) external view returns (bool) {
        return usedPermitNullifiers[permitNf];
    }

    function backing() external view returns (uint128 custodyBalance, uint128 supply) {
        (uint128 tot, , ) = custody.balances();
        return (tot, uint128(totalSupply));
    }

    function _assertBackingInvariant() internal view {
        (uint128 tot, uint128 reserved, uint128 free) = custody.balances();
        require(
            reserved == 0 && uint256(tot) >= totalSupply && uint256(free) >= totalSupply,
            "WFORT: backing invariant"
        );
    }

    function deposit(tag40 recipient) external payable returns (uint128 amount) {
        require(recipient != tag40(0), "WFORT: zero recipient");
        require(msg.hasDisclosedValue && msg.disclosedValue > 0, "WFORT: zero deposit");
        amount = custody.accept();
        require(amount > 0 && amount == msg.disclosedValue, "WFORT: accept mismatch");
        require(totalSupply + uint256(amount) <= uint256(type(uint128).max), "WFORT: supply overflow");
        totalSupply += uint256(amount);
        balances[recipient] += uint256(amount);
        _assertBackingInvariant();
        emit Transfer(tag40(0), recipient, uint256(amount));
        emit Deposit(msg.sender, recipient, amount);
    }

    function depositAndCall(address receiver, bytes memory data) external payable returns (uint128 amount) {
        require(receiver != address(0), "WFORT: zero receiver");
        require(msg.hasDisclosedValue && msg.disclosedValue > 0, "WFORT: zero deposit");
        amount = custody.accept();
        require(amount > 0 && amount == msg.disclosedValue, "WFORT: accept mismatch");
        require(totalSupply + uint256(amount) <= uint256(type(uint128).max), "WFORT: supply overflow");
        tag40 receiverTag = tag40.forSelf(receiver);
        totalSupply += uint256(amount);
        balances[receiverTag] += uint256(amount);
        _assertBackingInvariant();
        emit Transfer(tag40(0), receiverTag, uint256(amount));
        emit Deposit(msg.sender, receiverTag, amount);
        bytes4 magic = IFRC20Receiver(receiver).onFRC20Received(bytes40(msg.sender), uint256(amount), data);
        require(magic == FRC20_RECEIVER_OK, "WFORT: receiver rejected");
    }

    function _withdraw(tag40 owner, uint128 amount, bytes memory sealedEnvelope) internal returns (bytes32 noteCommitment) {
        require(amount > 0, "WFORT: zero withdraw");
        require(sealedEnvelope.length == SEALED_ENVELOPE_BYTES, "WFORT: bad envelope length");
        require(balances[owner] >= uint256(amount), "WFORT: insufficient balance");
        bytes32 envHash = sha3(sealedEnvelope);
        require(!usedEnvelopeHash[envHash], "WFORT: envelope already used");
        usedEnvelopeHash[envHash] = true;

        balances[owner] -= uint256(amount);
        totalSupply -= uint256(amount);
        noteCommitment = custody.emitSealedOutput(amount, sealedEnvelope);
        require(noteCommitment != bytes32(0), "WFORT: empty commitment");
        require(!usedPayoutCommitment[noteCommitment], "WFORT: commitment already used");
        usedPayoutCommitment[noteCommitment] = true;
        _assertBackingInvariant();

        emit Transfer(owner, tag40(0), uint256(amount));
        emit Withdrawal(owner, amount, noteCommitment);
    }

    function withdraw(uint128 amount, bytes memory sealedEnvelope) external returns (bytes32 noteCommitment) {
        return _withdraw(msg.sender, amount, sealedEnvelope);
    }

    function withdrawFrom(tag40 owner, uint128 amount, bytes memory sealedEnvelope) external returns (bytes32 noteCommitment) {
        uint256 cur = allowances[owner][msg.sender];
        require(cur >= uint256(amount), "WFORT: insufficient allowance");
        allowances[owner][msg.sender] = cur - uint256(amount);
        return _withdraw(owner, amount, sealedEnvelope);
    }

    function transfer(tag40 to, uint256 amount) external returns (bool) {
        require(to != tag40(0), "WFORT: zero recipient");
        tag40 from = msg.sender;
        require(balances[from] >= amount, "WFORT: insufficient balance");
        balances[from] -= amount;
        balances[to] += amount;
        emit Transfer(from, to, amount);
        return true;
    }

    function approve(tag40 spender, uint256 amount) external returns (bool) {
        require(spender != tag40(0), "WFORT: zero spender");
        allowances[msg.sender][spender] = amount;
        emit Approval(msg.sender, spender, amount);
        return true;
    }

    function transferFrom(tag40 from, tag40 to, uint256 amount) external returns (bool) {
        require(to != tag40(0), "WFORT: zero recipient");
        uint256 cur = allowances[from][msg.sender];
        require(cur >= amount, "WFORT: insufficient allowance");
        require(balances[from] >= amount, "WFORT: insufficient balance");
        allowances[from][msg.sender] = cur - amount;
        balances[from] -= amount;
        balances[to] += amount;
        emit Transfer(from, to, amount);
        return true;
    }

    function transferAndCall(address to, uint256 amount, bytes memory data) external returns (bool) {
        require(to != address(0), "WFORT: zero recipient");
        tag40 from = msg.sender;
        tag40 toTag = tag40.forSelf(to);
        require(balances[from] >= amount, "WFORT: insufficient balance");
        balances[from] -= amount;
        balances[toTag] += amount;
        emit Transfer(from, toTag, amount);
        bytes4 magic = IFRC20Receiver(to).onFRC20Received(bytes40(from), amount, data);
        require(magic == FRC20_RECEIVER_OK, "WFORT: receiver rejected");
        return true;
    }

    function consumeScopedPermitAndCall(
        private bytes32 spendSk,
        private bytes32 tagSalt,
        private bytes32 permitNonce,
        private uint128 remainingCap,
        bytes32 tokenOwnerTag,
        address spender,
        bytes32 spenderHash,
        bytes32 operationHash,
        bytes32 genesisDigest,
        bytes32 assetHash,
        bytes32 domainSep,
        bytes32 permitDigest,
        bytes32 permitNf,
        uint128 maxAmount,
        uint128 amount,
        uint64 expiryMs,
        bytes memory callbackData,
        bytes memory zkProof
    ) external shielded returns (bool) {
        circuit {
            bytes32 tagCtx = poseidon2(0x46540106, assetHash, tagSalt);
            require(poseidon2(0x46540107, spendSk, tagCtx) == tokenOwnerTag);
            bytes32 scopeHash = poseidon2(
                0x46542606,
                domainSep,
                genesisDigest,
                assetHash,
                spenderHash,
                operationHash
            );
            require(
                poseidon2(0x46542608, scopeHash, tokenOwnerTag, maxAmount, expiryMs, permitNonce)
                    == permitDigest
            );
            require(poseidon2(0x46542607, domainSep, spendSk, permitDigest) == permitNf);
            require(maxAmount == amount + remainingCap);
            bind(spender);
        }

        require(domainSeparator != bytes32(0) && domainSep == domainSeparator, "FRC2634: domain mismatch");
        require(genesisDigest == crypto.poseidon2(genesisHash), "FRC2634: genesis mismatch");
        require(assetHash == crypto.poseidon2(this.address), "FRC2634: asset mismatch");
        require(spender != address(0), "FRC2634: zero spender");
        require(spenderHash == crypto.poseidon2(spender), "FRC2634: spender mismatch");
        require(operationHash == crypto.poseidon2(callbackData), "FRC2634: operationHash mismatch");
        require(block.timestamp <= expiryMs, "FRC2634: permit expired");
        require(amount > 0 && amount <= maxAmount, "FRC2634: invalid amount");
        require(!usedPermitNullifiers[permitNf], "FRC2634: permit already consumed");

        tag40 owner = tag40.forSelf(tokenOwnerTag);
        tag40 spenderTag = tag40.forSelf(spender);
        require(balances[owner] >= uint256(amount), "FRC2634: insufficient balance");

        usedPermitNullifiers[permitNf] = true;
        balances[owner] -= uint256(amount);
        balances[spenderTag] += uint256(amount);
        emit Transfer(owner, spenderTag, uint256(amount));
        emit ScopedPermitConsumed(permitNf, tokenOwnerTag, spender, amount, operationHash);

        if (callbackData.length > 0) {
            bytes4 magic = IFRC20Receiver(spender).onFRC20Received(bytes40(owner), uint256(amount), callbackData);
            require(magic == FRC20_RECEIVER_OK, "FRC2634: spender callback rejected");
        }
        return true;
    }
}
