# `ShieldedAssetVault` Encrypted Note Format & Event Commitment Ordering (`FSV\x01`)

This specification defines the canonical client-side note encryption format (`FSV\x01`) and exact
commitment/event layouts for `ShieldedAssetVault` (`contracts/core/ShieldedAssetVault.for`) so any
wallet (including Honeypot) can deterministically reconstruct the depth-20 KoalaBear Poseidon2
Merkle tree from `/logs`, trial-decrypt owned multi-asset vault notes after clearing browser storage,
verify commitments against on-chain leaves, and spend/withdraw them without external coordination.

---

## 1. Note Commitment & Nullifier Equations

All domain separators are strictly `< KOALABEAR_MODULUS (0x7f000001)`:

- `domainSeparator = Poseidon2Compress(Poseidon2Compress(Poseidon2(vaultAddress), Poseidon2(chainId_u64_le)), Poseidon2(genesisHash))` (wallets can also query `domainSeparator()` directly via `fort_call`)
- `ownerPk = Poseidon2Sponge(0x46540101, [spendSk])` (`DOM_SPEND_PK`)
- `stealth = Poseidon2Sponge(0x46543401, [ownerPk, tweak])` (`DOM_FRC34_OWNER`)
- `assetHash = Poseidon2HashBytes(assetTag32)` (32-byte raw contract address of the FRC-20 / FRC-34 / WFORT asset)
- `noteCommitment = Poseidon2Sponge(0x46545301, [domainSeparator, assetHash, stealth, limbs5_pad8(value_u128), blinding])` (`DOM_FS_NOTE`)
- `noteNullifier = Poseidon2Sponge(0x46545302, [domainSeparator, spendSk, noteCommitment])` (`DOM_FS_NF`)
- `claimCommitment = Poseidon2Sponge(0x46545306, [domainSeparator, claimSecret, claimNonce])` (`DOM_FS_CLAIM`)
- `claimNullifier = Poseidon2Sponge(0x46545307, [domainSeparator, claimSecret, fromPoolHash, claimCommitment])` (`DOM_FS_CLAIM_NF`, scoped by `fromPoolHash = Poseidon2HashBytes(fromPool)`)
- **Bound-funding refund scoping:** Refunds opened by `consumeBoundFunding` (surplus) or `refundExpiredBoundFunding` (expired unconsumed intent) are scoped strictly under `fromPool = tag32(boundFundingKey(target, asset, intentHash))` (emitted as `pool` in `ShieldedClaimOpened`), preventing any cross-asset or cross-intent refund claim poisoning. Query `claimAmount(fromPool, claimCommitment)` and `claimAsset(fromPool, claimCommitment)` before proving `shieldedClaimToNote`.

`auxHash = Poseidon2HashBytes(encryptedNotes)` binds the exact ciphertext payload inside every
`ShieldedAssetVault` STARK proof.

> **On-Chain Framing & Privacy Note (`SWAP-016`):** `ShieldedAssetVault` binds `auxHash == crypto.poseidon2(encryptedNotes)`
> inside the STARK proof but does not parse `FSV\x01` ciphertexts on-chain. Wallets MUST validate slot lengths (`1236 * N`),
> `"FSV\x01"` headers, MAC tags, and reconstructed note commitments during scanning. Because on-chain AMM events disclose
> trade amounts and asset addresses, privacy-conscious wallets should default to B3 Vault notes with split denominations,
> rotated `positionSalt`s on V3/V4 LP re-entry, and FIP-103 relayers.

---

## 2. `encryptedNotes` Wire Format (`FSV\x01`)

`encryptedNotes` is the direct concatenation of `N` fixed-size **1,236-byte** encrypted note slots
(`N = 2` for two-output events; `N = 1` for single-change events). Slot `i` corresponds strictly to
output commitment `i` emitted in the same event.

### Single `FSV\x01` Slot Layout (`1,236` bytes total)

| Offset | Length | Field | Description |
|---:|---:|---|---|
| `0` | `4` | `magic` | ASCII `"FSV\x01"` (`0x46, 0x53, 0x56, 0x01`) |
| `4` | `1088` | `kem_ct` | Fresh ML-KEM-768 encapsulation to recipient's `viewing_ek` (`sharedSecret` = 32 bytes) |
| `1092` | `112` | `ciphertext` | `plaintext XOR SHAKE256("fort:fsv:note-enc:v1:" \|\| sharedSecret \|\| kem_ct, 112)` |
| `1204` | `32` | `mac` | `SHA3-256("fort:fsv:note-mac:v1:" \|\| sharedSecret \|\| kem_ct \|\| ciphertext)` |

### Decrypted Plaintext Layout (`112` bytes total)

| Offset | Length | Field | Encoding |
|---:|---:|---|---|
| `0` | `32` | `asset` | Raw 32-byte contract `tag32` (Bech32m payload of the underlying `fort1...` token) |
| `32` | `32` | `tweak` | 32-byte stealth derivation tweak (`stealth = P(0x46543401, ownerPk, tweak)`) |
| `64` | `32` | `blinding` | 32-byte KoalaBear note blinding factor |
| `96` | `16` | `value` | `uint128` little-endian token base units |

### Trial Decryption & Verification Algorithm

For each 1,236-byte slot `slotIndex` in `encryptedNotes`:
1. Verify `slot[0..4] == "FSV\x01"`.
2. Decapsulate `sharedSecret = ML-KEM-768.decapsulate(kem_ct, viewing_dk)`.
3. Verify `mac == SHA3-256("fort:fsv:note-mac:v1:" || sharedSecret || kem_ct || ciphertext)` in constant time.
4. Decrypt `plaintext = ciphertext XOR SHAKE256("fort:fsv:note-enc:v1:" || sharedSecret || kem_ct, 112)`.
5. Extract `(asset, tweak, blinding, value)`.
6. Compute `assetHash = Poseidon2HashBytes(asset)`, `stealth = P(0x46543401, ownerPk, tweak)`, and
   `computedCm = P(0x46545301, domainSeparator, assetHash, stealth, limbs5_pad8(value), blinding)`.
7. Verify `computedCm == eventCommitments[slotIndex]`. If `asset` is also emitted in the event, verify
   `asset == eventAsset` (or `assetHash == eventAssetHash` for `ShieldedNoteTransferred`).
8. Compute `nullifier = P(0x46545302, domainSeparator, spendSk, computedCm)` and check
   `ShieldedAssetVault.isNullified(nullifier)`.

---

## 3. Event Commitment Ordering & FIP-4 `args_hex` Offsets

Forlica encodes **all** event parameters (indexed and non-indexed) sequentially in declaration order
in the log's `args_hex` payload. Dynamic `bytes` values are prefixed with a 2-byte `u16 LE` length.

Every `ShieldedAssetVault` Merkle leaf insertion occurs in exact log order `(block_height, tx_index, log_index)`:

| Event | Signature | Inserted Leaves (in exact order) | `args_hex` Offsets | `encryptedNotes` Slot Mapping |
|---|---|---|---|---|
| `ShieldedDeposited` | `(tag32 asset, bytes32 outCm0, bytes32 outCm1, uint128 amount, bytes32 auxHash, bytes encryptedNotes)` | `[outCm0, outCm1]` (2 leaves) | `asset: 0..32`, `outCm0: 32..64`, `outCm1: 64..96`, `amount: 96..112`, `auxHash: 112..144`, `encryptedNotes: u16@144` | `slot 0 -> outCm0`, `slot 1 -> outCm1` |
| `ShieldedNoteTransferred` | `(bytes32 assetHash, bytes32 nf0, bytes32 nf1, bytes32 outCm0, bytes32 outCm1, bytes32 auxHash, bytes encryptedNotes)` | `[outCm0, outCm1]` (2 leaves) | `assetHash: 0..32`, `nf0: 32..64`, `nf1: 64..96`, `outCm0: 96..128`, `outCm1: 128..160`, `auxHash: 160..192`, `encryptedNotes: u16@192` | `slot 0 -> outCm0`, `slot 1 -> outCm1` |
| `ShieldedPoolFunded` | `(tag32 pool, tag32 asset, bytes32 nf0, bytes32 nf1, bytes32 changeCm, uint128 amount, bytes32 auxHash, bytes encryptedNotes)` | `[changeCm]` (1 leaf) | `pool: 0..32`, `asset: 32..64`, `nf0: 64..96`, `nf1: 96..128`, `changeCm: 128..160`, `amount: 160..176`, `auxHash: 176..208`, `encryptedNotes: u16@208` | `slot 0 -> changeCm` |
| `ShieldedClaimMinted` | `(bytes32 claimCommitment, bytes32 claimNf, tag32 asset, bytes32 outCm0, bytes32 outCm1, uint128 amount, bytes32 auxHash, bytes encryptedNotes)` | `[outCm0, outCm1]` (2 leaves) | `claimCommitment: 0..32`, `claimNf: 32..64`, `asset: 64..96`, `outCm0: 96..128`, `outCm1: 128..160`, `amount: 160..176`, `auxHash: 176..208`, `encryptedNotes: u16@208` | `slot 0 -> outCm0`, `slot 1 -> outCm1` |
| `ShieldedWithdrawn` | `(tag32 asset, bytes32 nf0, bytes32 nf1, bytes32 changeCm, uint128 amount, bytes32 auxHash, bytes encryptedNotes)` | `[changeCm]` (1 leaf) | `asset: 0..32`, `nf0: 32..64`, `nf1: 64..96`, `changeCm: 96..128`, `amount: 128..144`, `auxHash: 144..176`, `encryptedNotes: u16@176` | `slot 0 -> changeCm` |

### Merkle Tree Validation

After replaying all five events in `(block_height, tx_index, log_index)` order into a depth-20
KoalaBear Poseidon2 Merkle tree (`ShieldedMapTree`), wallets MUST verify:
1. `localTree.nextIndex == ShieldedAssetVault.nextLeafIndex()`
2. `ShieldedAssetVault.isValidRoot(localTree.root()) == true`

before generating any `shieldedTransfer`, `shieldedFundPool`, or `shieldedWithdraw` STARK proof.
