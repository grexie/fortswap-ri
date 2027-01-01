// SPDX-License-Identifier: MIT
pragma forlica ^0.9.0;

import "../interfaces/IFRC165.for";
import "../interfaces/IFRC20.for";
import "../interfaces/IFRC2634ScopedPermit.for";

/// @title ScopedPermitFRC20 — Reference FRC-20 Token with Atomic FRC-2634 Scoped Permits
/// @notice Implements standard `IFRC20`, `IFRC20Push` (`transferAndCall`), and `IFRC2634ScopedPermit`:
///         - Preserves Fortitude's per-contract scoped caller tags (`msg.sender` is never assumed
///           identical across contracts).
///         - `consumeScopedPermitAndCall` verifies a wallet-built FIP-114 Level 2 STARK proof
///           at top-level (avoiding cross-contract proof forwarding) binding:
///             1. Token contract (`assetHash == poseidon2(this.address)`)
///             2. Spender contract (`spenderHash == poseidon2(spender)`)
///             3. Maximum amount (`maxAmount == amount + remainingCap`)
///             4. Specific operation / callback commitment (`operationHash == poseidon2(callbackData)`)
///             5. Expiry (`block.timestamp <= expiryMs`) & single-use nonce (`permitNf`)
///             6. Chain ID, genesis hash (`genesisDigest`), and `domainSeparator`
///             7. Proof of spending authority from owner's token-scoped identity (`tokenOwnerTag`)
///           then atomically transfers `amount` to `spender` and invokes `IFRC20Receiver(spender).onFRC20Received`
///           so Vault deposits and V2 Router swaps settle in ONE single zero-approve transaction.
///         - Public by design: FRC-20 debits/credits remain visible on-chain. Use `ShieldedFRC34Token`
///           for shielded note-in / note-out privacy.
contract ScopedPermitFRC20 is IFRC20, IFRC20Push, IFRC2634ScopedPermit, IFRC165 {
    bytes4 private constant FRC20_RECEIVER_OK = bytes4(0x150b7a02);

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

    event Transfer(tag40 indexed from, tag40 indexed to, uint256 value);
    event Approval(tag40 indexed owner, tag40 indexed spender, uint256 value);

    constructor(
        string memory _name,
        string memory _symbol,
        uint8 _decimals,
        string memory _iconUrl,
        uint256 _initialSupply,
        tag40 _initialHolder,
        uint64 _chainId,
        bytes32 _genesisHash
    ) {
        require(_chainId > 0, "FRC20Permit: zero chainId");
        require(_genesisHash != bytes32(0), "FRC20Permit: zero genesisHash");
        name = _name;
        symbol = _symbol;
        decimals = _decimals;
        iconUrl = _iconUrl;
        chainId = _chainId;
        genesisHash = _genesisHash;
        bytes32 genDigest = crypto.poseidon2(_genesisHash);
        bytes32 baseDom = crypto.poseidon2Compress(
            crypto.poseidon2(this.address),
            crypto.poseidon2(_chainId)
        );
        domainSeparator = crypto.poseidon2Compress(baseDom, genDigest);
        if (_initialSupply > 0) {
            require(_initialHolder != tag40(0), "FRC20Permit: zero holder");
            totalSupply = _initialSupply;
            balances[_initialHolder] = _initialSupply;
            emit Transfer(tag40(0), _initialHolder, _initialSupply);
        }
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

    function transfer(tag40 to, uint256 amount) external returns (bool) {
        require(to != tag40(0), "FRC20Permit: zero recipient");
        tag40 from = msg.sender;
        require(balances[from] >= amount, "FRC20Permit: insufficient balance");
        balances[from] -= amount;
        balances[to] += amount;
        emit Transfer(from, to, amount);
        return true;
    }

    function approve(tag40 spender, uint256 amount) external returns (bool) {
        require(spender != tag40(0), "FRC20Permit: zero spender");
        allowances[msg.sender][spender] = amount;
        emit Approval(msg.sender, spender, amount);
        return true;
    }

    function transferFrom(tag40 from, tag40 to, uint256 amount) external returns (bool) {
        require(to != tag40(0), "FRC20Permit: zero recipient");
        uint256 cur = allowances[from][msg.sender];
        require(cur >= amount, "FRC20Permit: insufficient allowance");
        require(balances[from] >= amount, "FRC20Permit: insufficient balance");
        allowances[from][msg.sender] = cur - amount;
        balances[from] -= amount;
        balances[to] += amount;
        emit Transfer(from, to, amount);
        return true;
    }

    function transferAndCall(address to, uint256 amount, bytes memory data) external returns (bool) {
        require(to != address(0), "FRC20Permit: zero recipient");
        tag40 from = msg.sender;
        tag40 toTag = tag40.forSelf(to);
        require(balances[from] >= amount, "FRC20Permit: insufficient balance");
        balances[from] -= amount;
        balances[toTag] += amount;
        emit Transfer(from, toTag, amount);
        bytes4 magic = IFRC20Receiver(to).onFRC20Received(bytes40(from), amount, data);
        require(magic == FRC20_RECEIVER_OK, "FRC20Permit: receiver rejected");
        return true;
    }

    /// @notice Atomically verifies an FRC-2634 Scoped Permit STARK proof, debits `tokenOwnerTag`,
    ///         credits `spender`, and executes `IFRC20Receiver(spender).onFRC20Received(owner, amount, callbackData)`
    ///         in a single transaction with zero prior `approve()`. Callable by the owner or any relayer
    ///         because `spender`, `maxAmount`, `expiryMs`, `operationHash == poseidon2(callbackData)`,
    ///         `domainSep`, `genesisDigest`, and `permitNf` are all cryptographically pinned in the STARK.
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
