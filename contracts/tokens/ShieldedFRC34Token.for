// SPDX-License-Identifier: MIT
pragma forlica ^0.9.0;

import "../interfaces/IFRC165.for";
import "../interfaces/IFRC34.for";

/// @title ShieldedFRC34Token — Canonical FRC-34 Token with Permissionless Contract-Only AMM Escrow
/// @notice Fully compliant with FRC-34 (IFRC34 = 0x8aca7b37) and FIP-114 Level 2:
///         - Zero user wallet addresses ever enter calldata, storage, or events.
///         - Users move shielded notes into any AMM/Vault contract's escrow via `shieldedDepositToEscrow`
///           (verified by a Fip114L2Air ZK-STARK proof with exact 128-bit value conservation).
///         - Only the credited contract (`msg.sender` enforced by fort-vm `call-contract`) can move
///           its escrow balance (`transferEscrow`) or issue a 1-to-1 unique output claim (`openEscrowClaim`)
///           which the recipient redeems back into unlinkable FRC-34 Merkle leaves (`shieldedClaimFromEscrow`).
///         - Supply conservation invariant: sum(unspent notes in `entries`) + totalEscrowed == totalSupply.
contract ShieldedFRC34Token is IFRC34, IFRC34Escrow, IFRC165 {
    string public name;
    string public symbol;
    uint8 public decimals;
    string public iconUrl;
    bytes32 public genesisHash;
    bytes32 public domainSeparator;
    uint128 public totalSupply;
    uint128 public maxSupply;
    bytes32 public minterCommitment;
    uint128 public totalEscrowed;

    noteset private entries;
    noteset private kvEntries;
    mapping(bytes32 => bool) private seenCommitments;
    mapping(bytes32 => bool) private seenKvCommitments;

    /// Contract-only escrow balances (keyed strictly by contract address, NEVER user wallets).
    mapping(address => uint128) public escrowBalance;
    /// Depositor-bound escrow receipts keyed by `(targetContract, depositCommitment)` so uncredited
    /// escrow sitting in a vault can NEVER be front-run or claimed by another caller.
    mapping(address => mapping(bytes32 => uint128)) public escrowDepositAmount;
    mapping(address => mapping(bytes32 => bool)) private usedEscrowDeposits;
    /// 1-to-1 unique shielded disbursement claims scoped by `(fromContract, claimCommitment)`
    /// so no external contract can poison another contract's claim namespace.
    mapping(address => mapping(bytes32 => uint128)) public escrowClaimAmount;
    mapping(address => mapping(bytes32 => bool)) private usedEscrowClaims;

    event ShieldedEscrowDeposited(address indexed targetContract, bytes32 indexed depositCommitment, bytes32 indexed nf0, bytes32 nf1, bytes32 changeCm, uint128 amount, bytes32 auxHash, bytes encryptedNotes);
    event EscrowDepositConsumed(address indexed targetContract, bytes32 indexed depositCommitment, uint128 amount);
    event EscrowTransferred(address indexed fromContract, address indexed toContract, uint128 amount);
    event EscrowClaimOpened(address indexed fromContract, bytes32 indexed claimCommitment, uint128 amount);
    event ShieldedEscrowClaimed(bytes32 indexed claimCommitment, bytes32 indexed claimNf, bytes32 outCm0, bytes32 outCm1, uint128 amount, bytes32 auxHash, bytes encryptedNotes);

    constructor(
        string memory _name,
        string memory _symbol,
        uint8 _decimals,
        string memory _iconUrl,
        bytes32 _minterCommitment,
        uint128 _maxSupply,
        uint64 _chainId,
        bytes32 _genesisHash
    ) {
        require(_minterCommitment != bytes32(0), "FRC34: zero minter");
        require(_maxSupply > 0, "FRC34: zero maxSupply");
        require(_chainId > 0, "FRC34: zero chainId");
        require(_genesisHash != bytes32(0), "FRC34: zero genesisHash");
        name = _name;
        symbol = _symbol;
        decimals = _decimals;
        iconUrl = _iconUrl;
        genesisHash = _genesisHash;
        bytes32 baseDom = crypto.poseidon2Compress(
            crypto.poseidon2(this.address),
            crypto.poseidon2(_chainId)
        );
        domainSeparator = crypto.poseidon2Compress(baseDom, crypto.poseidon2(_genesisHash));
        minterCommitment = _minterCommitment;
        maxSupply = _maxSupply;
        totalSupply = 0;
        totalEscrowed = 0;
    }

    function merkleRoot() external view returns (bytes32) {
        return entries.root();
    }

    function nextLeafIndex() external view returns (uint64) {
        return entries.nextIndex();
    }

    function isValidRoot(bytes32 root) external view returns (bool) {
        return entries.isValidRoot(root);
    }

    function isNullified(bytes32 nullifier) external view returns (bool) {
        return entries.isNullified(nullifier);
    }

    function kvMerkleRoot() external view returns (bytes32) {
        return kvEntries.root();
    }

    function kvNextLeafIndex() external view returns (uint64) {
        return kvEntries.nextIndex();
    }

    function isValidKvRoot(bytes32 root) external view returns (bool) {
        return kvEntries.isValidRoot(root);
    }

    function isKvNullified(bytes32 nullifier) external view returns (bool) {
        return kvEntries.isNullified(nullifier);
    }

    function shieldedMint(
        private bytes32 minterSk,
        private bytes32 mintNonce,
        private bytes32 outMap0,
        private bytes32 outSlot0,
        private bytes32 outStealth0,
        private bytes32 outBlind0,
        private uint128 valOut0,
        private bytes32 outMap1,
        private bytes32 outSlot1,
        private bytes32 outStealth1,
        private bytes32 outBlind1,
        private uint128 valOut1,
        bytes32 domainSep,
        uint128 amount,
        bytes32 minterComm,
        bytes32 mintNf,
        bytes32 outCm0,
        bytes32 outCm1,
        bytes32 auxHash,
        bytes memory encryptedNotes,
        bytes memory zkProof
    ) external shielded returns (bool) {
        circuit {
            require(poseidon2(DOM_SPEND_PK, minterSk) == minterComm);
            require(poseidon2(DOM_FRC34_MINT_NF, domainSep, minterSk, mintNonce) == mintNf);

            bytes32 mtag0 = poseidon2(DOM_FRC34_MAP, domainSep, outMap0, outSlot0);
            require(poseidon2(DOM_FRC34_ENTRY, mtag0, outStealth0, valOut0, outBlind0) == outCm0);

            bytes32 mtag1 = poseidon2(DOM_FRC34_MAP, domainSep, outMap1, outSlot1);
            require(poseidon2(DOM_FRC34_ENTRY, mtag1, outStealth1, valOut1, outBlind1) == outCm1);

            require(amount == valOut0 + valOut1);
            bind(auxHash);
        }

        require(domainSeparator != bytes32(0) && domainSep == domainSeparator, "FRC34: domain mismatch");
        require(amount > 0, "FRC34: zero mint");
        require(minterComm == minterCommitment, "FRC34: invalid minter");
        require(outCm0 != outCm1, "FRC34: duplicate output");
        require(!seenCommitments[outCm0] && !seenCommitments[outCm1], "FRC34: seen commitment");
        require(auxHash == crypto.poseidon2(encryptedNotes), "FRC34: auxHash mismatch");
        uint128 nextSupply = totalSupply + amount;
        require(nextSupply <= maxSupply, "FRC34: maxSupply exceeded");

        entries.nullify(mintNf);
        totalSupply = nextSupply;
        seenCommitments[outCm0] = true;
        seenCommitments[outCm1] = true;
        entries.insert(outCm0);
        entries.insert(outCm1);
        emit ShieldedMint(mintNf, outCm0, outCm1, amount, auxHash, encryptedNotes);
        return true;
    }

    function shieldedTransfer(
        private bytes32 spendSk,
        private bool active1,
        private bytes32 tweak0,
        private bytes32 map0,
        private bytes32 slot0,
        private bytes32 blind0,
        private uint128 valIn0,
        private merkle20 path0,
        private bytes32 tweak1,
        private bytes32 map1,
        private bytes32 slot1,
        private bytes32 blind1,
        private uint128 valIn1,
        private merkle20 path1,
        private bytes32 outMap0,
        private bytes32 outSlot0,
        private bytes32 outStealth0,
        private bytes32 outBlind0,
        private uint128 valOut0,
        private bytes32 outMap1,
        private bytes32 outSlot1,
        private bytes32 outStealth1,
        private bytes32 outBlind1,
        private uint128 valOut1,
        bytes32 domainSep,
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
            bytes32 mtag0 = poseidon2(DOM_FRC34_MAP, domainSep, map0, slot0);
            bytes32 cm0 = poseidon2(DOM_FRC34_ENTRY, mtag0, stealth0, valIn0, blind0);
            bytes32 compNf0 = poseidon2(DOM_FRC34_NF, domainSep, spendSk, cm0);
            require(compNf0 == nf0);
            require(merkleRoot(cm0, path0) == anchorRoot);

            bytes32 stealth1 = poseidon2(DOM_FRC34_OWNER, ownerPk, tweak1);
            bytes32 mtag1 = poseidon2(DOM_FRC34_MAP, domainSep, map1, slot1);
            bytes32 cm1 = poseidon2(DOM_FRC34_ENTRY, mtag1, stealth1, valIn1, blind1);
            bytes32 compNf1 = poseidon2(DOM_FRC34_NF, domainSep, spendSk, cm1);
            require(compNf1 == nf1);
            require_if(active1, merkleRoot(cm1, path1) == anchorRoot);

            bytes32 outMtag0 = poseidon2(DOM_FRC34_MAP, domainSep, outMap0, outSlot0);
            require(poseidon2(DOM_FRC34_ENTRY, outMtag0, outStealth0, valOut0, outBlind0) == outCm0);

            bytes32 outMtag1 = poseidon2(DOM_FRC34_MAP, domainSep, outMap1, outSlot1);
            require(poseidon2(DOM_FRC34_ENTRY, outMtag1, outStealth1, valOut1, outBlind1) == outCm1);

            require(compNf0 != compNf1);
            require(valIn0 + valIn1 == valOut0 + valOut1);
            bind(auxHash);
        }

        require(domainSeparator != bytes32(0) && domainSep == domainSeparator, "FRC34: domain mismatch");
        require(entries.isValidRoot(anchorRoot), "FRC34: unknown root");
        require(nf0 != nf1, "FRC34: duplicate nf");
        require(outCm0 != outCm1, "FRC34: duplicate output");
        require(!seenCommitments[outCm0] && !seenCommitments[outCm1], "FRC34: seen commitment");
        require(auxHash == crypto.poseidon2(encryptedNotes), "FRC34: auxHash mismatch");

        entries.nullify(nf0);
        entries.nullify(nf1);
        seenCommitments[outCm0] = true;
        seenCommitments[outCm1] = true;
        entries.insert(outCm0);
        entries.insert(outCm1);
        emit ShieldedTransfer(nf0, nf1, outCm0, outCm1, auxHash, encryptedNotes);
        return true;
    }

    function shieldedBurn(
        private bytes32 spendSk,
        private bool active1,
        private bytes32 tweak0,
        private bytes32 map0,
        private bytes32 slot0,
        private bytes32 blind0,
        private uint128 valIn0,
        private merkle20 path0,
        private bytes32 tweak1,
        private bytes32 map1,
        private bytes32 slot1,
        private bytes32 blind1,
        private uint128 valIn1,
        private merkle20 path1,
        private bytes32 changeMap,
        private bytes32 changeSlot,
        private bytes32 changeStealth,
        private bytes32 changeBlind,
        private uint128 valChange,
        bytes32 domainSep,
        bytes32 anchorRoot,
        bytes32 nf0,
        bytes32 nf1,
        bytes32 changeCm,
        uint128 burnAmount,
        bytes32 auxHash,
        bytes memory encryptedNotes,
        bytes memory zkProof
    ) external shielded returns (bool) {
        circuit {
            require_zero_if_inactive(active1, valIn1);
            bytes32 ownerPk = poseidon2(DOM_SPEND_PK, spendSk);

            bytes32 stealth0 = poseidon2(DOM_FRC34_OWNER, ownerPk, tweak0);
            bytes32 mtag0 = poseidon2(DOM_FRC34_MAP, domainSep, map0, slot0);
            bytes32 cm0 = poseidon2(DOM_FRC34_ENTRY, mtag0, stealth0, valIn0, blind0);
            bytes32 compNf0 = poseidon2(DOM_FRC34_NF, domainSep, spendSk, cm0);
            require(compNf0 == nf0);
            require(merkleRoot(cm0, path0) == anchorRoot);

            bytes32 stealth1 = poseidon2(DOM_FRC34_OWNER, ownerPk, tweak1);
            bytes32 mtag1 = poseidon2(DOM_FRC34_MAP, domainSep, map1, slot1);
            bytes32 cm1 = poseidon2(DOM_FRC34_ENTRY, mtag1, stealth1, valIn1, blind1);
            bytes32 compNf1 = poseidon2(DOM_FRC34_NF, domainSep, spendSk, cm1);
            require(compNf1 == nf1);
            require_if(active1, merkleRoot(cm1, path1) == anchorRoot);

            bytes32 chMtag = poseidon2(DOM_FRC34_MAP, domainSep, changeMap, changeSlot);
            require(poseidon2(DOM_FRC34_ENTRY, chMtag, changeStealth, valChange, changeBlind) == changeCm);

            require(compNf0 != compNf1);
            require(valIn0 + valIn1 == valChange + burnAmount);
            bind(auxHash);
        }

        require(domainSeparator != bytes32(0) && domainSep == domainSeparator, "FRC34: domain mismatch");
        require(burnAmount > 0, "FRC34: zero burn");
        require(totalSupply >= burnAmount, "FRC34: insufficient supply");
        require(entries.isValidRoot(anchorRoot), "FRC34: unknown root");
        require(nf0 != nf1, "FRC34: duplicate nf");
        require(!seenCommitments[changeCm], "FRC34: seen commitment");
        require(auxHash == crypto.poseidon2(encryptedNotes), "FRC34: auxHash mismatch");

        entries.nullify(nf0);
        entries.nullify(nf1);
        seenCommitments[changeCm] = true;
        entries.insert(changeCm);
        totalSupply -= burnAmount;
        emit ShieldedBurn(nf0, nf1, changeCm, burnAmount, auxHash, encryptedNotes);
        return true;
    }

    function shieldedMapCreate(
        private bytes32 spendSk,
        private bytes32 mapId,
        private bytes32 slotKey,
        private bytes32 newTweak,
        private bytes32 newValHash,
        private bytes32 newBlind,
        bytes32 domainSep,
        bytes32 initNf,
        bytes32 newCm,
        bytes32 auxHash,
        bytes memory encryptedEntry,
        bytes memory zkProof
    ) external shielded returns (bool) {
        circuit {
            bytes32 ownerPk = poseidon2(DOM_SPEND_PK, spendSk);
            bytes32 mtag = poseidon2(DOM_FRC34_MAP, domainSep, mapId, slotKey);
            bytes32 newStealth = poseidon2(DOM_FRC34_OWNER, ownerPk, newTweak);
            require(poseidon2(DOM_FRC34_KV_INIT, domainSep, spendSk, mtag) == initNf);
            require(poseidon2(DOM_FRC34_KV, mtag, newStealth, newValHash, newBlind) == newCm);
            bind(auxHash);
        }

        require(domainSeparator != bytes32(0) && domainSep == domainSeparator, "FRC34: domain mismatch");
        require(auxHash == crypto.poseidon2(encryptedEntry), "FRC34: auxHash mismatch");
        require(!seenKvCommitments[newCm], "FRC34: kv seen");
        seenKvCommitments[newCm] = true;
        kvEntries.nullify(initNf);
        kvEntries.insert(newCm);
        emit ShieldedMapCreated(initNf, newCm, auxHash, encryptedEntry);
        return true;
    }

    function shieldedMapUpdate(
        private bytes32 spendSk,
        private bytes32 mapId,
        private bytes32 slotKey,
        private bytes32 prevTweak,
        private bytes32 prevValHash,
        private bytes32 prevBlind,
        private merkle20 prevPath,
        private bytes32 newTweak,
        private bytes32 newValHash,
        private bytes32 newBlind,
        bytes32 domainSep,
        bytes32 anchorRoot,
        bytes32 prevNf,
        bytes32 newCm,
        bytes32 auxHash,
        bytes memory encryptedEntry,
        bytes memory zkProof
    ) external shielded returns (bool) {
        circuit {
            bytes32 ownerPk = poseidon2(DOM_SPEND_PK, spendSk);
            bytes32 mtag = poseidon2(DOM_FRC34_MAP, domainSep, mapId, slotKey);
            bytes32 prevStealth = poseidon2(DOM_FRC34_OWNER, ownerPk, prevTweak);
            bytes32 prevCm = poseidon2(DOM_FRC34_KV, mtag, prevStealth, prevValHash, prevBlind);
            require(poseidon2(DOM_FRC34_NF, domainSep, spendSk, prevCm) == prevNf);
            require(merkleRoot(prevCm, prevPath) == anchorRoot);

            bytes32 newStealth = poseidon2(DOM_FRC34_OWNER, ownerPk, newTweak);
            require(poseidon2(DOM_FRC34_KV, mtag, newStealth, newValHash, newBlind) == newCm);
            bind(auxHash);
        }

        require(domainSeparator != bytes32(0) && domainSep == domainSeparator, "FRC34: domain mismatch");
        require(kvEntries.isValidRoot(anchorRoot), "FRC34: unknown kv root");
        require(auxHash == crypto.poseidon2(encryptedEntry), "FRC34: auxHash mismatch");
        require(!seenKvCommitments[newCm], "FRC34: kv seen");
        seenKvCommitments[newCm] = true;
        kvEntries.nullify(prevNf);
        kvEntries.insert(newCm);
        emit ShieldedMapUpdated(prevNf, newCm, auxHash, encryptedEntry);
        return true;
    }

    /// @notice Permissionlessly locks `escrowAmount` from owned FRC-34 shielded notes into `targetContract`'s
    ///         escrow balance, cryptographically bound to a unique `depositCommitment` inside the STARK proof
    ///         so ONLY the depositor (via ZK preimage or bound caller identity) can credit it in the Vault.
    function shieldedDepositToEscrow(
        private bytes32 spendSk,
        private bool active1,
        private bytes32 tweak0,
        private bytes32 map0,
        private bytes32 slot0,
        private bytes32 blind0,
        private uint128 valIn0,
        private merkle20 path0,
        private bytes32 tweak1,
        private bytes32 map1,
        private bytes32 slot1,
        private bytes32 blind1,
        private uint128 valIn1,
        private merkle20 path1,
        private bytes32 changeMap,
        private bytes32 changeSlot,
        private bytes32 changeStealth,
        private bytes32 changeBlind,
        private uint128 valChange,
        address targetContract,
        bytes32 targetHash,
        bytes32 depositCommitment,
        bytes32 domainSep,
        bytes32 anchorRoot,
        bytes32 nf0,
        bytes32 nf1,
        bytes32 changeCm,
        uint128 escrowAmount,
        bytes32 auxHash,
        bytes memory encryptedNotes,
        bytes memory zkProof
    ) external shielded returns (bool) {
        circuit {
            require_zero_if_inactive(active1, valIn1);
            bytes32 ownerPk = poseidon2(DOM_SPEND_PK, spendSk);

            bytes32 stealth0 = poseidon2(DOM_FRC34_OWNER, ownerPk, tweak0);
            bytes32 mtag0 = poseidon2(DOM_FRC34_MAP, domainSep, map0, slot0);
            bytes32 cm0 = poseidon2(DOM_FRC34_ENTRY, mtag0, stealth0, valIn0, blind0);
            bytes32 compNf0 = poseidon2(DOM_FRC34_NF, domainSep, spendSk, cm0);
            require(compNf0 == nf0);
            require(merkleRoot(cm0, path0) == anchorRoot);

            bytes32 stealth1 = poseidon2(DOM_FRC34_OWNER, ownerPk, tweak1);
            bytes32 mtag1 = poseidon2(DOM_FRC34_MAP, domainSep, map1, slot1);
            bytes32 cm1 = poseidon2(DOM_FRC34_ENTRY, mtag1, stealth1, valIn1, blind1);
            bytes32 compNf1 = poseidon2(DOM_FRC34_NF, domainSep, spendSk, cm1);
            require(compNf1 == nf1);
            require_if(active1, merkleRoot(cm1, path1) == anchorRoot);

            bytes32 chMtag = poseidon2(DOM_FRC34_MAP, domainSep, changeMap, changeSlot);
            require(poseidon2(DOM_FRC34_ENTRY, chMtag, changeStealth, valChange, changeBlind) == changeCm);

            require(compNf0 != compNf1);
            require(valIn0 + valIn1 == valChange + escrowAmount);
            bind(targetContract);
            bind(targetHash);
            bind(depositCommitment);
            bind(auxHash);
        }

        require(domainSeparator != bytes32(0) && domainSep == domainSeparator, "FRC34: domain mismatch");
        require(targetContract != address(0), "FRC34: zero target");
        require(targetHash == crypto.poseidon2(targetContract), "FRC34: targetHash mismatch");
        bool targetOptedIn = false;
        try IFRC34EscrowReceiver(targetContract).acceptsFRC34Escrow() returns (bool okRecv) {
            targetOptedIn = okRecv;
        } catch {}
        require(targetOptedIn, "FRC34: target must accept escrow");
        require(depositCommitment != bytes32(0), "FRC34: zero depositCommitment");
        require(!usedEscrowDeposits[targetContract][depositCommitment], "FRC34: depositCommitment used");
        require(escrowAmount > 0, "FRC34: zero escrow");
        require(entries.isValidRoot(anchorRoot), "FRC34: unknown root");
        require(nf0 != nf1, "FRC34: duplicate nf");
        require(!seenCommitments[changeCm], "FRC34: seen commitment");
        require(auxHash == crypto.poseidon2(encryptedNotes), "FRC34: auxHash mismatch");

        entries.nullify(nf0);
        entries.nullify(nf1);
        seenCommitments[changeCm] = true;
        entries.insert(changeCm);
        usedEscrowDeposits[targetContract][depositCommitment] = true;
        escrowDepositAmount[targetContract][depositCommitment] = escrowAmount;
        escrowBalance[targetContract] += escrowAmount;
        totalEscrowed += escrowAmount;
        emit ShieldedEscrowDeposited(targetContract, depositCommitment, nf0, nf1, changeCm, escrowAmount, auxHash, encryptedNotes);
        return true;
    }

    /// @notice Consumes a depositor-bound escrow receipt owned by `msg.sender` (the credited Vault/AMM contract).
    function consumeEscrowDeposit(bytes32 depositCommitment, uint128 amount) external returns (bool) {
        require(depositCommitment != bytes32(0), "FRC34: zero depositCommitment");
        require(amount > 0, "FRC34: zero amount");
        address targetContract = address(msg.sender);
        require(escrowBalance[targetContract] >= amount, "FRC34: insufficient escrow");
        uint128 deposited = escrowDepositAmount[targetContract][depositCommitment];
        require(deposited > 0 && deposited == amount, "FRC34: invalid escrow deposit");
        escrowDepositAmount[targetContract][depositCommitment] = 0;
        emit EscrowDepositConsumed(targetContract, depositCommitment, amount);
        return true;
    }

    /// @notice Contract-to-contract escrow balance transfer (msg.sender is the calling contract's address).
    function transferEscrow(address toContract, uint128 amount) external returns (bool) {
        require(toContract != address(0), "FRC34: zero target");
        require(amount > 0, "FRC34: zero amount");
        bool toOptedIn = false;
        try IFRC34EscrowReceiver(toContract).acceptsFRC34Escrow() returns (bool okTo) {
            toOptedIn = okTo;
        } catch {}
        require(toOptedIn, "FRC34: target must accept escrow");
        address fromContract = address(msg.sender);
        require(escrowBalance[fromContract] >= amount, "FRC34: insufficient escrow");
        escrowBalance[fromContract] -= amount;
        escrowBalance[toContract] += amount;
        emit EscrowTransferred(fromContract, toContract, amount);
        return true;
    }

    /// @notice Contract debits its own escrow balance to open (or additively top up an unclaimed)
    ///         shielded disbursement claim namespaced strictly under `(msg.sender, claimCommitment)`.
    ///         Reverts if `(msg.sender, claimCommitment)` was already redeemed/nullified (`amount == 0 && used == true`).
    function openEscrowClaim(bytes32 claimCommitment, uint128 amount) external returns (bool) {
        require(claimCommitment != bytes32(0), "FRC34: zero claim");
        require(amount > 0, "FRC34: zero amount");
        address fromContract = address(msg.sender);
        require(escrowBalance[fromContract] >= amount, "FRC34: insufficient escrow");
        uint128 existing = escrowClaimAmount[fromContract][claimCommitment];
        if (usedEscrowClaims[fromContract][claimCommitment]) {
            require(existing > 0, "FRC34: claim already redeemed");
            escrowClaimAmount[fromContract][claimCommitment] = existing + amount;
        } else {
            usedEscrowClaims[fromContract][claimCommitment] = true;
            escrowClaimAmount[fromContract][claimCommitment] = amount;
        }
        escrowBalance[fromContract] -= amount;
        emit EscrowClaimOpened(fromContract, claimCommitment, amount);
        return true;
    }

    /// @notice Redeems an open escrow claim scoped to `(fromContract, claimCommitment)` directly into
    ///         two fresh unlinkable FRC-34 Merkle leaves without ever exposing the recipient's wallet address.
    function shieldedClaimFromEscrow(
        private bytes32 claimSecret,
        private bytes32 claimNonce,
        private bytes32 outMap0,
        private bytes32 outSlot0,
        private bytes32 outStealth0,
        private bytes32 outBlind0,
        private uint128 valOut0,
        private bytes32 outMap1,
        private bytes32 outSlot1,
        private bytes32 outStealth1,
        private bytes32 outBlind1,
        private uint128 valOut1,
        address fromContract,
        bytes32 fromContractHash,
        bytes32 domainSep,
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
            require(poseidon2(0x46545307, domainSep, claimSecret, fromContractHash, claimCommitment) == claimNf);

            bytes32 mtag0 = poseidon2(DOM_FRC34_MAP, domainSep, outMap0, outSlot0);
            require(poseidon2(DOM_FRC34_ENTRY, mtag0, outStealth0, valOut0, outBlind0) == outCm0);

            bytes32 mtag1 = poseidon2(DOM_FRC34_MAP, domainSep, outMap1, outSlot1);
            require(poseidon2(DOM_FRC34_ENTRY, mtag1, outStealth1, valOut1, outBlind1) == outCm1);

            require(amount == valOut0 + valOut1);
            bind(fromContract);
            bind(auxHash);
        }

        require(domainSeparator != bytes32(0) && domainSep == domainSeparator, "FRC34: domain mismatch");
        require(fromContract != address(0), "FRC34: zero fromContract");
        require(fromContractHash == crypto.poseidon2(fromContract), "FRC34: fromContractHash mismatch");
        uint128 owed = escrowClaimAmount[fromContract][claimCommitment];
        require(owed > 0 && owed == amount, "FRC34: invalid claim");
        require(outCm0 != outCm1, "FRC34: duplicate output");
        require(!seenCommitments[outCm0] && !seenCommitments[outCm1], "FRC34: seen commitment");
        require(auxHash == crypto.poseidon2(encryptedNotes), "FRC34: auxHash mismatch");

        entries.nullify(claimNf);
        escrowClaimAmount[fromContract][claimCommitment] = 0;
        totalEscrowed -= amount;
        seenCommitments[outCm0] = true;
        seenCommitments[outCm1] = true;
        entries.insert(outCm0);
        entries.insert(outCm1);
        emit ShieldedEscrowClaimed(claimCommitment, claimNf, outCm0, outCm1, amount, auxHash, encryptedNotes);
        return true;
    }
}
