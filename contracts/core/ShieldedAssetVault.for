// SPDX-License-Identifier: MIT
pragma forlica ^0.9.0;

import "../interfaces/IFRC165.for";
import "../interfaces/IFRC20.for";
import "../interfaces/IFRC34.for";
import "../interfaces/IFortSwapVault.for";

/// @title ShieldedAssetVault — Unified FIP-114 Level 2 Multi-Asset Shielded Settlement & ERC-6909 Vault
/// @notice Enables FortSwap V2, V3, and V4 to trade ANY pair of:
///         - KIND_FRC20        (1): Any FRC-20 token (`0x4b0d7034`, including `WFORT` for native FORT)
///                                  with balance-delta verification
///         - KIND_FRC34_ESCROW (2): Any permissionless escrow-capable FRC-34 token (`IFRC34Escrow`)
///         Native FORT (`address(0)`) MUST be wrapped through immutable `WFORT` before entering the Vault.
///         Unmodified legacy FRC-34 tokens (`KIND_FRC34_LEGACY = 3`) are accurately detected by `assetKind()`
///         and rejected on custody entry/exit so the Vault remains 100% trustless with zero steward keys.
///
///         All internal user balances live in a single depth-20 KoalaBear Poseidon2 Merkle tree (`notes`)
///         with domain-separated multi-asset commitments:
///           `noteCm = Poseidon2(0x46545301, domainSep, assetHash, stealth, limbs5(amount), blinding)`
///         so swaps, LP deposits, and fee collections never expose persistent user wallet addresses.
contract ShieldedAssetVault is IFortSwapVault, IFRC20Receiver, IFRC34EscrowReceiver, IFRC165 {
    uint8 private constant KIND_NATIVE_FORT = 0;
    uint8 private constant KIND_FRC20 = 1;
    uint8 private constant KIND_FRC34_ESCROW = 2;
    uint8 private constant KIND_FRC34_LEGACY = 3;
    bytes4 private constant FRC20_RECEIVER_OK = bytes4(0x150b7a02);

    bytes32 public genesisHash;
    bytes32 public domainSeparator;
    uint8 private _unlocked;

    /// Depth-20 KoalaBear Poseidon2 shielded multi-asset note tree (`ERC-6909` shielded claims).
    noteset private notes;
    mapping(bytes32 => bool) private seenNotes;

    /// Asset classification cache (0 = Native FORT, 1 = FRC20, 2 = FRC34Escrow, 3 = FRC34Legacy).
    mapping(address => uint8) private detectedKind;
    mapping(address => bool) private kindInitialized;

    /// Tracked custody totals for balance-delta settlement on FRC34Escrow & FRC20 push tokens.
    mapping(address => uint128) private trackedEscrow;
    mapping(address => uint256) private trackedFrc20Balance;
    /// Per-pool / per-router credited vault balances (strictly conserved against underlying custody).
    mapping(address => mapping(address => uint128)) public poolBalance;
    /// Intent-bound pool funding keyed by `bk = poseidon2Compress(poseidon2Compress(poseidon2(pool), poseidon2(asset)), intentHash)`.
    /// Single-use per `bk` (`boundUsed[bk]`), and refunds open strictly under `fromPool = address(bk)` so
    /// unrelated callers/tokens can never poison a depositor's `refundClaim` namespace.
    mapping(bytes32 => bool) private boundUsed;
    mapping(bytes32 => uint128) private boundAmt;
    mapping(bytes32 => bytes32) private boundRef;
    mapping(bytes32 => uint64) private boundExp;

    /// 1-to-1 unique shielded payout claims scoped by `sha3(abi.encode(fromPool, asset, claimCommitment))`.
    mapping(bytes32 => address) private claimAss;
    mapping(bytes32 => uint128) private claimAmt;
    mapping(bytes32 => bool) private claimUsed;

    event AssetRegistered(address indexed asset, uint8 kind);
    event ShieldedDeposited(address indexed asset, bytes32 outCm0, bytes32 outCm1, uint128 amount, bytes32 auxHash, bytes encryptedNotes);
    event ShieldedNoteTransferred(bytes32 indexed assetHash, bytes32 indexed nf0, bytes32 indexed nf1, bytes32 outCm0, bytes32 outCm1, bytes32 auxHash, bytes encryptedNotes);
    event ShieldedPoolFunded(address indexed pool, address indexed asset, bytes32 indexed nf0, bytes32 nf1, bytes32 changeCm, uint128 amount, bytes32 auxHash, bytes encryptedNotes);
    event ShieldedClaimOpened(address indexed pool, address indexed asset, bytes32 indexed claimCommitment, uint128 amount);
    event ShieldedClaimMinted(bytes32 indexed claimCommitment, bytes32 indexed claimNf, address indexed asset, bytes32 outCm0, bytes32 outCm1, uint128 amount, bytes32 auxHash, bytes encryptedNotes);
    event ShieldedWithdrawn(address indexed asset, bytes32 indexed nf0, bytes32 indexed nf1, bytes32 changeCm, uint128 amount, bytes32 auxHash, bytes encryptedNotes);

    function _enter() internal {
        require(_unlocked == 1, "Vault: reentrant");
        _unlocked = 0;
    }

    function _exit() internal {
        _unlocked = 1;
    }

    modifier nonReentrant() {
        _enter();
        _;
        _exit();
    }

    constructor(uint64 _chainId, bytes32 _genesisHash) {
        require(_chainId > 0, "Vault: zero chainId");
        require(_genesisHash != bytes32(0), "Vault: zero genesisHash");
        genesisHash = _genesisHash;
        _unlocked = 1;
        bytes32 baseDom = crypto.poseidon2Compress(
            crypto.poseidon2(this.address),
            crypto.poseidon2(_chainId)
        );
        domainSeparator = crypto.poseidon2Compress(baseDom, crypto.poseidon2(_genesisHash));
    }

    function merkleRoot() external view returns (bytes32) {
        return notes.root();
    }

    function nextLeafIndex() external view returns (uint64) {
        return notes.nextIndex();
    }

    function isValidRoot(bytes32 root) external view returns (bool) {
        return notes.isValidRoot(root);
    }

    function isNullified(bytes32 nullifier) external view returns (bool) {
        return notes.isNullified(nullifier);
    }

    function assetKind(address asset) external view returns (uint8) {
        if (asset == address(0)) {
            return KIND_NATIVE_FORT;
        }
        if (kindInitialized[asset]) {
            return detectedKind[asset];
        }
        return _probeAssetKind(asset);
    }

    function _probeAssetKind(address asset) internal view returns (uint8) {
        if (asset == address(0)) {
            return KIND_NATIVE_FORT;
        }
        try IFRC165(asset).supportsInterface(type(IFRC34Escrow).interfaceId) returns (bool isEscrow) {
            if (isEscrow) {
                return KIND_FRC34_ESCROW;
            }
        } catch {}
        try IFRC165(asset).supportsInterface(bytes4(0x8aca7b37)) returns (bool isFrc34) {
            if (isFrc34) {
                return KIND_FRC34_LEGACY;
            }
        } catch {}
        return KIND_FRC20;
    }

    function _resolveKind(address asset) internal returns (uint8) {
        if (asset == address(0)) {
            return KIND_NATIVE_FORT;
        }
        if (kindInitialized[asset]) {
            return detectedKind[asset];
        }
        uint8 k = _probeAssetKind(asset);
        detectedKind[asset] = k;
        kindInitialized[asset] = true;
        emit AssetRegistered(asset, k);
        return k;
    }

    function _pullFrc20From(address asset, bytes40 ownerTag, uint128 amount) internal {
        require(ownerTag != bytes40(0), "Vault: zero ownerTag");
        uint256 beforeBal = IFRC20(asset).balanceOf(this.address);
        bool ok = IFRC20(asset).transferFrom(ownerTag, this.address, uint256(amount));
        require(ok, "Vault: FRC20 transferFrom failed");
        uint256 afterBal = IFRC20(asset).balanceOf(this.address);
        require(afterBal >= beforeBal && (afterBal - beforeBal) == uint256(amount), "Vault: FRC20 delta mismatch");
        trackedFrc20Balance[asset] = afterBal;
    }

    function acceptsFRC34Escrow() external pure returns (bool) {
        return true;
    }

    function _pullUnderlying(address asset, uint8 kind, uint128 amount) internal {
        require(amount > 0, "Vault: zero amount");
        if (kind == KIND_NATIVE_FORT) {
            revert("Vault: wrap native FORT via WFORT");
        } else if (kind == KIND_FRC20) {
            _pullFrc20From(asset, tag40.forContract(address(msg.sender), asset), amount);
        } else if (kind == KIND_FRC34_ESCROW) {
            revert("Vault: use commitment-bound FRC34 escrow deposit");
        } else {
            revert("Vault: legacy FRC34 unsupported; use IFRC34Escrow");
        }
    }

    function _boundKey(address pool, address asset, bytes32 intentHash) internal pure returns (bytes32) {
        return crypto.poseidon2Compress(
            crypto.poseidon2Compress(crypto.poseidon2(pool), crypto.poseidon2(asset)),
            intentHash
        );
    }

    function _claimKey(address fromPool, address asset, bytes32 claimCommitment) internal pure returns (bytes32) {
        return sha3(abi.encode(fromPool, asset, claimCommitment));
    }

    function _checkOut2(
        bytes32 domainSep,
        bytes32 outCm0,
        bytes32 outCm1
    ) internal view {
        require(domainSeparator != bytes32(0) && domainSep == domainSeparator, "Vault: dom");
        require(outCm0 != outCm1 && !seenNotes[outCm0] && !seenNotes[outCm1], "Vault: note");
    }

    function _checkSpend1(
        bytes32 domainSep,
        bytes32 anchorRoot,
        bytes32 nf0,
        bytes32 nf1,
        bytes32 changeCm
    ) internal view {
        require(domainSeparator != bytes32(0) && domainSep == domainSeparator, "Vault: dom");
        require(notes.isValidRoot(anchorRoot), "Vault: root");
        require(nf0 != nf1 && !seenNotes[changeCm], "Vault: nf/chg");
    }

    function _insert2(bytes32 outCm0, bytes32 outCm1) internal {
        notes.insert(outCm0);
        notes.insert(outCm1);
    }

    function _markOut2(bytes32 outCm0, bytes32 outCm1) internal {
        seenNotes[outCm0] = true;
        seenNotes[outCm1] = true;
    }

    function _spendAndInsert1(bytes32 nf0, bytes32 nf1, bytes32 changeCm) internal {
        notes.nullify(nf0);
        notes.nullify(nf1);
        seenNotes[changeCm] = true;
        notes.insert(changeCm);
    }

    function boundFundingKey(address pool, address asset, bytes32 intentHash) external pure returns (bytes32) {
        return _boundKey(pool, asset, intentHash);
    }

    function boundPoolFunding(address pool, address asset, bytes32 intentHash) external view returns (uint128) {
        return boundAmt[_boundKey(pool, asset, intentHash)];
    }

    function claimAmount(address fromPool, address asset, bytes32 claimCommitment) external view returns (uint128) {
        return claimAmt[_claimKey(fromPool, asset, claimCommitment)];
    }

    function claimAsset(address fromPool, address asset, bytes32 claimCommitment) external view returns (address) {
        return claimAss[_claimKey(fromPool, asset, claimCommitment)];
    }

    function _openClaim(address fromPool, address asset, bytes32 claimCommitment, uint128 amount) internal {
        require(claimCommitment != bytes32(0) && amount > 0, "Vault: bad claim");
        bytes32 ck = _claimKey(fromPool, asset, claimCommitment);
        if (claimUsed[ck]) {
            require(claimAmt[ck] > 0 && claimAss[ck] == asset, "Vault: claim used");
            claimAmt[ck] += amount;
        } else {
            claimUsed[ck] = true;
            claimAss[ck] = asset;
            claimAmt[ck] = amount;
        }
        emit ShieldedClaimOpened(fromPool, asset, claimCommitment, amount);
    }

    function _creditBoundFunding(
        address pool,
        address asset,
        bytes32 intentHash,
        bytes32 refundClaim,
        uint64 refundAfterMs,
        uint128 amount
    ) internal {
        require(pool != address(0) && intentHash != bytes32(0) && refundClaim != bytes32(0), "Vault: bad bound");
        require(refundAfterMs > block.timestamp, "Vault: expired refund");
        bytes32 bk = _boundKey(pool, asset, intentHash);
        require(!boundUsed[bk] && boundAmt[bk] == 0, "Vault: bound used");
        require(!claimUsed[_claimKey(address(bk), asset, refundClaim)], "Vault: refund used");
        boundUsed[bk] = true;
        boundAmt[bk] = amount;
        boundRef[bk] = refundClaim;
        boundExp[bk] = refundAfterMs;
    }

    function _consumeEscrowReceipt(address pool, address asset, uint128 amount, bytes32 depositNonce) internal {
        require(pool != address(0) && amount > 0, "Vault: bad escrow");
        require(_resolveKind(asset) == KIND_FRC34_ESCROW, "Vault: not FRC34Escrow");
        bytes32 depCommit = crypto.poseidon2Compress(
            crypto.poseidon2Compress(crypto.poseidon2(pool), crypto.poseidon2(address(msg.sender))),
            depositNonce
        );
        require(IFRC34Escrow(asset).consumeEscrowDeposit(depCommit, amount), "Vault: escrow consume failed");
        trackedEscrow[asset] += amount;
    }

    /// @notice Atomic push-deposit hook for `IFRC20Push.transferAndCall(vault, amount, data)`
    ///         (as well as `IWFORT.depositAndCall` and `IFRC2634ScopedPermit.consumeScopedPermitAndCall`).
    ///         Strictly requires the 104-byte intent-bound funding envelope (`SWAP-002`):
    ///         - `104 B`: `abi.encode(address targetPool, bytes32 intentHash, bytes32 refundClaim, uint64 refundAfterMs)`
    ///                    -> credits intent-bound `boundPoolFunding[targetPool][asset][intentHash]`
    ///         Legacy 32-byte unbound pool pushes are permanently rejected so pre-funded credit can
    ///         never be front-run or swept by third parties.
    function onFRC20Received(bytes40 from, uint256 amount, bytes memory data) external nonReentrant returns (bytes4) {
        require(from != bytes40(0), "Vault: zero sender");
        require(amount > 0 && amount <= uint256(type(uint128).max), "Vault: invalid amount");
        require(data.length == 104, "Vault: bound funding requires 104B");
        address asset = address(msg.sender);
        uint8 kind = _resolveKind(asset);
        require(kind == KIND_FRC20, "Vault: sender not FRC20");
        uint256 curBal = IFRC20(asset).balanceOf(this.address);
        require(curBal >= trackedFrc20Balance[asset] + amount, "Vault: FRC20 push delta mismatch");
        trackedFrc20Balance[asset] = curBal;
        (address bPool, bytes32 bIntent, bytes32 bRefund, uint64 bAfter) = abi.decode(
            data,
            (address, bytes32, bytes32, uint64)
        );
        _creditBoundFunding(bPool, asset, bIntent, bRefund, bAfter, uint128(amount));
        return FRC20_RECEIVER_OK;
    }

    /// @notice Direct deposit of contract-owned FRC-20 into the calling router/pool's own vault credit (`pool == address(msg.sender)`).
    ///         For wallet-owned FRC-20 tokens (distinct per-contract scoped tags), use `onFRC20Received`
    ///         (push / FRC-2634 scoped permit) or `shieldDepositFRC20WithTagProof` + `shieldedFundPool`.
    function depositDirectToPool(address pool, address asset, uint128 amount) external nonReentrant returns (bool) {
        require(pool != address(0) && pool == address(msg.sender), "Vault: self-only direct");
        uint8 kind = _resolveKind(asset);
        _pullUnderlying(asset, kind, amount);
        poolBalance[pool][asset] += amount;
        return true;
    }

    /// @notice Depositor-bound direct pool funding from an `IFRC34Escrow` receipt (strictly `pool == address(msg.sender)`, e.g. `FortSwapV2Router`).
    ///         For 2-tx funding of external pools, use `depositDirectToPoolFRC34EscrowBound`.
    function depositDirectToPoolFRC34Escrow(
        address pool,
        address asset,
        uint128 amount,
        bytes32 depositNonce
    ) external nonReentrant returns (bool) {
        require(pool == address(msg.sender), "Vault: use bound deposit");
        _consumeEscrowReceipt(pool, asset, amount, depositNonce);
        poolBalance[pool][asset] += amount;
        return true;
    }

    /// @notice Intent-bound direct pool funding from an `IFRC34Escrow` receipt (MEV-safe for 2-tx V2/V3/V4 funding).
    function depositDirectToPoolFRC34EscrowBound(
        address pool,
        address asset,
        uint128 amount,
        bytes32 depositNonce,
        bytes32 intentHash,
        bytes32 refundClaim,
        uint64 refundAfterMs
    ) external nonReentrant returns (bool) {
        _consumeEscrowReceipt(pool, asset, amount, depositNonce);
        _creditBoundFunding(pool, asset, intentHash, refundClaim, refundAfterMs, amount);
        return true;
    }

    /// @notice ZK-proven wallet FRC-20 shielded deposit for ANY unmodified FRC-20 token across distinct
    ///         per-contract scoped caller tags: proves ownership of `tokenOwnerTag` on `asset` with `expiryMs`
    ///         and mints two unlinkable shielded Vault notes in one atomic transaction.
    function shieldDepositFRC20WithTagProof(
        private bytes32 spendSk,
        private bytes32 tagSalt,
        private bytes32 outStealth0,
        private bytes32 outBlind0,
        private uint128 valOut0,
        private bytes32 outStealth1,
        private bytes32 outBlind1,
        private uint128 valOut1,
        address asset,
        bytes32 assetHash,
        bytes32 tokenOwnerTag,
        bytes32 domainSep,
        uint64 expiryMs,
        uint128 amount,
        bytes32 outCm0,
        bytes32 outCm1,
        bytes32 auxHash,
        bytes memory encryptedNotes,
        bytes memory zkProof
    ) external shielded returns (bool) {
        circuit {
            bytes32 tagCtx = poseidon2(0x46540106, assetHash, tagSalt);
            require(poseidon2(0x46540107, spendSk, tagCtx) == tokenOwnerTag);
            require(poseidon2(0x46545301, domainSep, assetHash, outStealth0, valOut0, outBlind0) == outCm0);
            require(poseidon2(0x46545301, domainSep, assetHash, outStealth1, valOut1, outBlind1) == outCm1);
            require(amount == valOut0 + valOut1);
            bind(asset);
            bind(expiryMs);
            bind(auxHash);
        }

        _enter();
        require(auxHash == crypto.poseidon2(encryptedNotes), "Vault: aux");
        _checkOut2(domainSep, outCm0, outCm1);
        require(assetHash == crypto.poseidon2(asset), "Vault: tag");
        require(block.timestamp <= expiryMs && amount > 0, "Vault: exp/amt");

        require(_resolveKind(asset) == KIND_FRC20, "Vault: not FRC20");
        _markOut2(outCm0, outCm1);
        _pullFrc20From(asset, tag40.forContract(tokenOwnerTag, asset), amount);

        _insert2(outCm0, outCm1);
        emit ShieldedDeposited(asset, outCm0, outCm1, amount, auxHash, encryptedNotes);
        _exit();
        return true;
    }

    /// @notice Depositor-bound shielded deposit from an `IFRC34Escrow` token.
    ///         Proves knowledge of `(depositSecret, depositNonce)` for `depositCommitment` inside the STARK
    ///         and atomically consumes the exact escrow receipt on `asset`, making front-running impossible.
    function shieldDepositFRC34Escrow(
        private bytes32 depositSecret,
        private bytes32 depositNonce,
        private bytes32 outStealth0,
        private bytes32 outBlind0,
        private uint128 valOut0,
        private bytes32 outStealth1,
        private bytes32 outBlind1,
        private uint128 valOut1,
        address asset,
        bytes32 assetHash,
        bytes32 domainSep,
        bytes32 depositCommitment,
        bytes32 depositNf,
        uint128 amount,
        bytes32 outCm0,
        bytes32 outCm1,
        bytes32 auxHash,
        bytes memory encryptedNotes,
        bytes memory zkProof
    ) external shielded returns (bool) {
        circuit {
            require(poseidon2(0x46545309, domainSep, depositSecret, depositNonce) == depositCommitment);
            require(poseidon2(0x4654530A, domainSep, depositSecret, depositCommitment) == depositNf);
            require(poseidon2(0x46545301, domainSep, assetHash, outStealth0, valOut0, outBlind0) == outCm0);
            require(poseidon2(0x46545301, domainSep, assetHash, outStealth1, valOut1, outBlind1) == outCm1);
            require(amount == valOut0 + valOut1);
            bind(asset);
            bind(auxHash);
        }

        _enter();
        require(auxHash == crypto.poseidon2(encryptedNotes), "Vault: aux");
        _checkOut2(domainSep, outCm0, outCm1);
        require(assetHash == crypto.poseidon2(asset) && amount > 0, "Vault: amt/asset");

        require(_resolveKind(asset) == KIND_FRC34_ESCROW, "Vault: not FRC34Escrow");
        _markOut2(outCm0, outCm1);
        notes.nullify(depositNf);
        require(IFRC34Escrow(asset).consumeEscrowDeposit(depositCommitment, amount), "Vault: escrow");
        trackedEscrow[asset] += amount;

        _insert2(outCm0, outCm1);
        emit ShieldedDeposited(asset, outCm0, outCm1, amount, auxHash, encryptedNotes);
        _exit();
        return true;
    }

    /// @notice Target pool/router consumes intent-bound funding for `intentHash`.
    ///         If `requiredAmount == type(uint128).max`, consumes 100% into `poolBalance[address(msg.sender)][asset]`
    ///         and returns the consumed amount. Otherwise consumes exact `requiredAmount` and refunds any
    ///         `(funded - requiredAmount)` surplus into the depositor's pre-bound Vault claim (returns refund).
    function consumeBoundFunding(address asset, bytes32 intentHash, uint128 requiredAmount) external nonReentrant returns (uint128) {
        address target = address(msg.sender);
        bytes32 bk = _boundKey(target, asset, intentHash);
        uint128 funded = boundAmt[bk];
        if (funded == 0 && (requiredAmount == 0 || requiredAmount == type(uint128).max)) {
            return 0;
        }
        require(funded > 0 && block.timestamp < boundExp[bk], "Vault: bound expired");
        bytes32 rClaim = boundRef[bk];
        boundAmt[bk] = 0;
        boundRef[bk] = bytes32(0);
        boundExp[bk] = 0;
        if (requiredAmount == type(uint128).max) {
            poolBalance[target][asset] += funded;
            return funded;
        }
        require(funded >= requiredAmount, "Vault: low bound");
        if (requiredAmount > 0) {
            poolBalance[target][asset] += requiredAmount;
        }
        uint128 refundAmount = funded - requiredAmount;
        if (refundAmount > 0) {
            _openClaim(address(bk), asset, rClaim, refundAmount);
        }
        return refundAmount;
    }

    /// @notice Permissionlessly refunds expired unconsumed bound funding into the depositor's pre-bound Vault claim
    ///         scoped strictly under `fromPool = address(boundFundingKey(target, asset, intentHash))`.
    function refundExpiredBoundFunding(address target, address asset, bytes32 intentHash) external nonReentrant returns (uint128 refunded) {
        bytes32 bk = _boundKey(target, asset, intentHash);
        refunded = boundAmt[bk];
        require(refunded > 0 && block.timestamp > boundExp[bk], "Vault: refund locked");
        bytes32 rClaim = boundRef[bk];
        boundAmt[bk] = 0;
        boundRef[bk] = bytes32(0);
        boundExp[bk] = 0;
        _openClaim(address(bk), asset, rClaim, refunded);
    }

    /// @notice Moves credited vault balance from calling pool/router (`address(msg.sender)`) to another pool/router.
    function poolTransferCredit(address asset, address toPool, uint128 amount) external nonReentrant returns (bool) {
        require(toPool != address(0), "Vault: zero toPool");
        require(amount > 0, "Vault: zero amount");
        address fromPool = address(msg.sender);
        require(poolBalance[fromPool][asset] >= amount, "Vault: insufficient pool credit");
        poolBalance[fromPool][asset] -= amount;
        poolBalance[toPool][asset] += amount;
        return true;
    }

    /// @notice Pool converts credited vault balance into a 1-to-1 unlinkable shielded payout claim
    ///         scoped strictly under `(address(msg.sender), claimCommitment)`.
    function poolEmitShieldedClaim(address asset, bytes32 claimCommitment, uint128 amount) external nonReentrant returns (bool) {
        address fromPool = address(msg.sender);
        require(poolBalance[fromPool][asset] >= amount, "Vault: insufficient pool credit");
        poolBalance[fromPool][asset] -= amount;
        _openClaim(fromPool, asset, claimCommitment, amount);
        return true;
    }

    /// @notice Pool disburses credited vault balance directly to an FRC-20 `tag40` (passed as `bytes40`,
    ///         checksum-verified by the asset contract) or an opted-in `IFRC34EscrowReceiver` contract.
    function poolDisburseDirect(address asset, bytes40 recipient, uint128 amount) external nonReentrant returns (bool) {
        require(recipient != bytes40(0) && address(recipient) != this.address, "Vault: invalid recipient");
        require(amount > 0, "Vault: zero amount");
        address fromPool = address(msg.sender);
        require(poolBalance[fromPool][asset] >= amount, "Vault: insufficient pool credit");
        uint8 kind = _resolveKind(asset);
        poolBalance[fromPool][asset] -= amount;
        if (kind == KIND_FRC20) {
            bool ok20 = IFRC20(asset).transfer(recipient, uint256(amount));
            require(ok20, "Vault: FRC20 transfer failed");
            trackedFrc20Balance[asset] = IFRC20(asset).balanceOf(this.address);
        } else if (kind == KIND_FRC34_ESCROW) {
            address recv = address(recipient);
            bool optedIn = false;
            try IFRC34EscrowReceiver(recv).acceptsFRC34Escrow() returns (bool ok) {
                optedIn = ok;
            } catch {}
            require(optedIn, "Vault: FRC34 recipient must opt in");
            trackedEscrow[asset] -= amount;
            bool ok34 = IFRC34Escrow(asset).transferEscrow(recv, amount);
            require(ok34, "Vault: FRC34 escrow transfer failed");
        } else {
            revert("Vault: direct disburse requires FRC20 or FRC34Escrow");
        }
        return true;
    }

    /// @notice Shorter exit for FRC-34Escrow: opens an escrow claim directly on the token contract
    ///         without an intermediate Vault note (linkable to the swap/burn tx; use `poolEmitShieldedClaim`
    ///         for stronger unlinkability via Vault notes). For FRC-20 legs, derives `tag40.forContract(tokenClaimCommitment, asset)`
    ///         so mixed FRC-20/FRC-34 pairs settle in one call.
    function poolDisburseToClaim(address asset, bytes32 tokenClaimCommitment, uint128 amount) external nonReentrant returns (bool) {
        require(tokenClaimCommitment != bytes32(0), "Vault: zero claim");
        require(amount > 0, "Vault: zero amount");
        address fromPool = address(msg.sender);
        require(poolBalance[fromPool][asset] >= amount, "Vault: insufficient pool credit");
        uint8 kind = _resolveKind(asset);
        poolBalance[fromPool][asset] -= amount;
        if (kind == KIND_FRC20) {
            require(address(tokenClaimCommitment) != this.address, "Vault: self disburse");
            bool ok20 = IFRC20(asset).transfer(tag40.forContract(tokenClaimCommitment, asset), uint256(amount));
            require(ok20, "Vault: FRC20 transfer failed");
            trackedFrc20Balance[asset] = IFRC20(asset).balanceOf(this.address);
        } else if (kind == KIND_FRC34_ESCROW) {
            trackedEscrow[asset] -= amount;
            bool ok34 = IFRC34Escrow(asset).openEscrowClaim(tokenClaimCommitment, amount);
            require(ok34, "Vault: FRC34 openEscrowClaim failed");
        } else {
            revert("Vault: claim disburse requires FRC20 or FRC34Escrow");
        }
        return true;
    }

    /// @notice Shields contract-owned FRC-20 into two fresh unlinkable shielded Vault notes.
    function shieldDeposit(
        private bytes32 outStealth0,
        private bytes32 outBlind0,
        private uint128 valOut0,
        private bytes32 outStealth1,
        private bytes32 outBlind1,
        private uint128 valOut1,
        address asset,
        bytes32 assetHash,
        bytes32 domainSep,
        uint128 amount,
        bytes32 outCm0,
        bytes32 outCm1,
        bytes32 auxHash,
        bytes memory encryptedNotes,
        bytes memory zkProof
    ) external shielded returns (bool) {
        circuit {
            require(poseidon2(0x46545301, domainSep, assetHash, outStealth0, valOut0, outBlind0) == outCm0);
            require(poseidon2(0x46545301, domainSep, assetHash, outStealth1, valOut1, outBlind1) == outCm1);
            require(amount == valOut0 + valOut1);
            bind(asset);
            bind(auxHash);
        }

        _enter();
        require(auxHash == crypto.poseidon2(encryptedNotes), "Vault: aux");
        _checkOut2(domainSep, outCm0, outCm1);
        require(assetHash == crypto.poseidon2(asset), "Vault: asset");

        uint8 kind = _resolveKind(asset);
        _markOut2(outCm0, outCm1);
        _pullUnderlying(asset, kind, amount);

        _insert2(outCm0, outCm1);
        emit ShieldedDeposited(asset, outCm0, outCm1, amount, auxHash, encryptedNotes);
        _exit();
        return true;
    }

    /// @notice Fully private 2-in / 2-out shielded transfer of internal multi-asset Vault notes.
    function shieldedTransfer(
        private bytes32 spendSk,
        private bool active1,
        private bytes32 tweak0,
        private bytes32 blind0,
        private uint128 valIn0,
        private merkle20 path0,
        private bytes32 tweak1,
        private bytes32 blind1,
        private uint128 valIn1,
        private merkle20 path1,
        private bytes32 outStealth0,
        private bytes32 outBlind0,
        private uint128 valOut0,
        private bytes32 outStealth1,
        private bytes32 outBlind1,
        private uint128 valOut1,
        bytes32 domainSep,
        bytes32 assetHash,
        bytes32 anchorRoot,
        bytes32 nf0,
        bytes32 nf1,
        bytes32 outCm0,
        bytes32 outCm1,
        bytes32 auxHash,
        bytes memory encryptedNotes,
        bytes memory zkProof
    ) external shielded returns (bool) {
        circuit {
            require_zero_if_inactive(active1, valIn1);
            bytes32 ownerPk = poseidon2(DOM_SPEND_PK, spendSk);

            bytes32 stealth0 = poseidon2(DOM_FRC34_OWNER, ownerPk, tweak0);
            bytes32 cm0 = poseidon2(0x46545301, domainSep, assetHash, stealth0, valIn0, blind0);
            bytes32 compNf0 = poseidon2(0x46545302, domainSep, spendSk, cm0);
            require(compNf0 == nf0);
            require(merkleRoot(cm0, path0) == anchorRoot);

            bytes32 stealth1 = poseidon2(DOM_FRC34_OWNER, ownerPk, tweak1);
            bytes32 cm1 = poseidon2(0x46545301, domainSep, assetHash, stealth1, valIn1, blind1);
            bytes32 compNf1 = poseidon2(0x46545302, domainSep, spendSk, cm1);
            require(compNf1 == nf1);
            require_if(active1, merkleRoot(cm1, path1) == anchorRoot);

            require(poseidon2(0x46545301, domainSep, assetHash, outStealth0, valOut0, outBlind0) == outCm0);
            require(poseidon2(0x46545301, domainSep, assetHash, outStealth1, valOut1, outBlind1) == outCm1);
            require(compNf0 != compNf1);
            require(valIn0 + valIn1 == valOut0 + valOut1);
            bind(auxHash);
        }

        _enter();
        require(auxHash == crypto.poseidon2(encryptedNotes), "Vault: aux");
        _checkOut2(domainSep, outCm0, outCm1);
        require(notes.isValidRoot(anchorRoot) && nf0 != nf1, "Vault: root/nf");

        notes.nullify(nf0);
        notes.nullify(nf1);
        _markOut2(outCm0, outCm1);
        _insert2(outCm0, outCm1);
        emit ShieldedNoteTransferred(assetHash, nf0, nf1, outCm0, outCm1, auxHash, encryptedNotes);
        _exit();
        return true;
    }

    /// @notice Spends shielded Vault notes to credit intent-bound `boundPoolFunding[pool][asset][intentHash]`,
    ///         enabling MEV-safe anonymous funding of any FortSwap V2 Pair, V3 Pool, or V4 Router.
    ///         Unused or expired funding automatically returns to `refundClaim` (zero stranded tokens).
    function shieldedFundPool(
        private bytes32 spendSk,
        private bool active1,
        private bytes32 tweak0,
        private bytes32 blind0,
        private uint128 valIn0,
        private merkle20 path0,
        private bytes32 tweak1,
        private bytes32 blind1,
        private uint128 valIn1,
        private merkle20 path1,
        private bytes32 changeStealth,
        private bytes32 changeBlind,
        private uint128 valChange,
        address pool,
        bytes32 poolHash,
        address asset,
        bytes32 assetHash,
        bytes32 domainSep,
        bytes32 anchorRoot,
        bytes32 nf0,
        bytes32 nf1,
        bytes32 changeCm,
        bytes32 intentHash,
        bytes32 refundClaim,
        uint64 refundAfterMs,
        uint128 amount,
        bytes32 auxHash,
        bytes memory encryptedNotes,
        bytes memory zkProof
    ) external shielded returns (bool) {
        circuit {
            require_zero_if_inactive(active1, valIn1);
            bytes32 ownerPk = poseidon2(DOM_SPEND_PK, spendSk);

            bytes32 stealth0 = poseidon2(DOM_FRC34_OWNER, ownerPk, tweak0);
            bytes32 cm0 = poseidon2(0x46545301, domainSep, assetHash, stealth0, valIn0, blind0);
            bytes32 compNf0 = poseidon2(0x46545302, domainSep, spendSk, cm0);
            require(compNf0 == nf0);
            require(merkleRoot(cm0, path0) == anchorRoot);

            bytes32 stealth1 = poseidon2(DOM_FRC34_OWNER, ownerPk, tweak1);
            bytes32 cm1 = poseidon2(0x46545301, domainSep, assetHash, stealth1, valIn1, blind1);
            bytes32 compNf1 = poseidon2(0x46545302, domainSep, spendSk, cm1);
            require(compNf1 == nf1);
            require_if(active1, merkleRoot(cm1, path1) == anchorRoot);

            require(poseidon2(0x46545301, domainSep, assetHash, changeStealth, valChange, changeBlind) == changeCm);
            require(compNf0 != compNf1);
            require(valIn0 + valIn1 == valChange + amount);
            bind(pool);
            bind(poolHash);
            bind(asset);
            bind(intentHash);
            bind(refundClaim);
            bind(refundAfterMs);
            bind(auxHash);
        }

        _enter();
        require(auxHash == crypto.poseidon2(encryptedNotes), "Vault: aux");
        _checkSpend1(domainSep, anchorRoot, nf0, nf1, changeCm);
        require(pool != address(0) && poolHash == crypto.poseidon2(pool), "Vault: pool");
        require(assetHash == crypto.poseidon2(asset) && amount > 0, "Vault: asset/amt");

        _spendAndInsert1(nf0, nf1, changeCm);
        _creditBoundFunding(pool, asset, intentHash, refundClaim, refundAfterMs, amount);
        emit ShieldedPoolFunded(pool, asset, nf0, nf1, changeCm, amount, auxHash, encryptedNotes);
        _exit();
        return true;
    }

    /// @notice Redeems a pool-emitted `(fromPool, claimCommitment)` directly into fresh shielded Vault notes
    ///         (zero dust loss, 100% slippage immune, zero wallet address linkability).
    function shieldedClaimToNote(
        private bytes32 claimSecret,
        private bytes32 claimNonce,
        private bytes32 outStealth0,
        private bytes32 outBlind0,
        private uint128 valOut0,
        private bytes32 outStealth1,
        private bytes32 outBlind1,
        private uint128 valOut1,
        address fromPool,
        bytes32 fromPoolHash,
        address asset,
        bytes32 domainSep,
        bytes32 assetHash,
        bytes32 claimCommitment,
        bytes32 claimNf,
        bytes32 outCm0,
        bytes32 outCm1,
        uint128 amount,
        bytes32 auxHash,
        bytes memory encryptedNotes,
        bytes memory zkProof
    ) external shielded returns (bool) {
        circuit {
            require(poseidon2(0x46545306, domainSep, claimSecret, claimNonce) == claimCommitment);
            require(poseidon2(0x46545307, domainSep, claimSecret, fromPoolHash, assetHash, claimCommitment) == claimNf);
            require(poseidon2(0x46545301, domainSep, assetHash, outStealth0, valOut0, outBlind0) == outCm0);
            require(poseidon2(0x46545301, domainSep, assetHash, outStealth1, valOut1, outBlind1) == outCm1);
            require(amount == valOut0 + valOut1);
            bind(fromPool);
            bind(asset);
            bind(auxHash);
        }

        _enter();
        require(auxHash == crypto.poseidon2(encryptedNotes), "Vault: aux");
        _checkOut2(domainSep, outCm0, outCm1);
        require(fromPool != address(0) && fromPoolHash == crypto.poseidon2(fromPool), "Vault: pool");
        require(asset != address(0) && assetHash == crypto.poseidon2(asset), "Vault: asset");
        bytes32 ck = _claimKey(fromPool, asset, claimCommitment);
        uint128 owed = claimAmt[ck];
        require(owed > 0 && owed == amount && claimAss[ck] == asset, "Vault: claim");

        notes.nullify(claimNf);
        claimAmt[ck] = 0;
        _markOut2(outCm0, outCm1);
        _insert2(outCm0, outCm1);
        emit ShieldedClaimMinted(claimCommitment, claimNf, asset, outCm0, outCm1, amount, auxHash, encryptedNotes);
        _exit();
        return true;
    }

    /// @notice Withdraws shielded Vault notes back to underlying FRC-20 (`recipientOrClaim` = raw 32-byte recipient tag)
    ///         or FRC-34Escrow (`recipientOrClaim` = fresh `claimCommitment` opened on the FRC-34 token!).
    function shieldedWithdraw(
        private bytes32 spendSk,
        private bool active1,
        private bytes32 tweak0,
        private bytes32 blind0,
        private uint128 valIn0,
        private merkle20 path0,
        private bytes32 tweak1,
        private bytes32 blind1,
        private uint128 valIn1,
        private merkle20 path1,
        private bytes32 changeStealth,
        private bytes32 changeBlind,
        private uint128 valChange,
        address asset,
        bytes32 assetHash,
        bytes32 recipientOrClaim,
        bytes32 recipientHash,
        bytes32 domainSep,
        bytes32 anchorRoot,
        bytes32 nf0,
        bytes32 nf1,
        bytes32 changeCm,
        uint128 amount,
        bytes32 auxHash,
        bytes memory encryptedNotes,
        bytes memory zkProof
    ) external shielded returns (bool) {
        circuit {
            require_zero_if_inactive(active1, valIn1);
            bytes32 ownerPk = poseidon2(DOM_SPEND_PK, spendSk);

            bytes32 stealth0 = poseidon2(DOM_FRC34_OWNER, ownerPk, tweak0);
            bytes32 cm0 = poseidon2(0x46545301, domainSep, assetHash, stealth0, valIn0, blind0);
            bytes32 compNf0 = poseidon2(0x46545302, domainSep, spendSk, cm0);
            require(compNf0 == nf0);
            require(merkleRoot(cm0, path0) == anchorRoot);

            bytes32 stealth1 = poseidon2(DOM_FRC34_OWNER, ownerPk, tweak1);
            bytes32 cm1 = poseidon2(0x46545301, domainSep, assetHash, stealth1, valIn1, blind1);
            bytes32 compNf1 = poseidon2(0x46545302, domainSep, spendSk, cm1);
            require(compNf1 == nf1);
            require_if(active1, merkleRoot(cm1, path1) == anchorRoot);

            require(poseidon2(0x46545301, domainSep, assetHash, changeStealth, valChange, changeBlind) == changeCm);
            require(compNf0 != compNf1);
            require(valIn0 + valIn1 == valChange + amount);
            bind(asset);
            bind(poseidon2Bytes(recipientOrClaim));
            bind(recipientHash);
            bind(auxHash);
        }

        _enter();
        require(auxHash == crypto.poseidon2(encryptedNotes), "Vault: aux");
        _checkSpend1(domainSep, anchorRoot, nf0, nf1, changeCm);
        require(assetHash == crypto.poseidon2(asset) && amount > 0, "Vault: asset/amt");
        require(recipientOrClaim != bytes32(0) && recipientHash == crypto.poseidon2(recipientOrClaim), "Vault: rcpt");

        _spendAndInsert1(nf0, nf1, changeCm);

        uint8 kind = _resolveKind(asset);
        if (kind == KIND_FRC20) {
            require(address(recipientOrClaim) != this.address, "Vault: self withdraw");
            bool okW20 = IFRC20(asset).transfer(tag40.forContract(recipientOrClaim, asset), uint256(amount));
            require(okW20, "Vault: FRC20 withdraw failed");
            trackedFrc20Balance[asset] = IFRC20(asset).balanceOf(this.address);
        } else if (kind == KIND_FRC34_ESCROW) {
            trackedEscrow[asset] -= amount;
            bool okW34 = IFRC34Escrow(asset).openEscrowClaim(recipientOrClaim, amount);
            require(okW34, "Vault: FRC34 openEscrowClaim failed");
        } else if (kind == KIND_FRC34_LEGACY) {
            revert("Vault: legacy FRC34 unsupported; use IFRC34Escrow");
        } else {
            revert("Vault: native FORT withdraw requires sealed output");
        }

        emit ShieldedWithdrawn(asset, nf0, nf1, changeCm, amount, auxHash, encryptedNotes);
        _exit();
        return true;
    }
}
