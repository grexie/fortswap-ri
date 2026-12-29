# FortSwap RI — Shielded Uniswap V2 / V3 / V4 Reference Implementation for Fortitude

**FortSwap RI** is the canonical open-source reference implementation of **Shielded Uniswap V2, V3, and V4** written in **Forlica (`.for`)** for the **Fortitude (`FORT`)** deterministic integer-only Solid Wasm blockchain (`wasm32-wasip2`, Protocol V14 / `v0.8.3`).

Every contract compiles cleanly via `forc --storage slots` to **`<= 65,536` bytes (`64 KiB`)** with **zero floating-point opcodes**, **post-quantum Plonky3 KoalaBear + Poseidon2-16 `FIP-114` Level 2 ZK-STARKs**, **`FORTCLN1` factory cloning**, and universal settlement across **any `FRC-20`, `FRC-34`, or wrapped native `FORT` (`WFORT`, `FIP-115`) pair**.

---

## Architecture Overview

```mermaid
flowchart TB
    subgraph Assets["Universal Pair Assets (Auto-Detected via FRC-165)"]
        FORT["Native Shielded FORT\n(asset == tag32(0), FIP-115)"]
        FRC20["Any FRC-20 Token\n(0xb03c3088)"]
        FRC34E["Any Escrow FRC-34 Token\n(0x8aca7b37 + IFRC34Escrow)"]
        FRC34L["Any Unmodified Legacy FRC-34\n(0x8aca7b37, FRC-4634 Bridge)"]
    end

    Vault["ShieldedAssetVault\n(FIP-114 L2 Multi-Asset Merkle Tree + ERC-6909 Pool Credits + Unlinkable Claims)"]

    FORT --> Vault
    FRC20 --> Vault
    FRC34E --> Vault
    FRC34L --> Vault

    subgraph V2["FortSwap V2 (Constant Product)"]
        V2F["FortSwapV2Factory\n(FORTCLN1 Clone)"]
        V2P["FortSwapV2Pair\n(x*y=k, 0.30%, TWAP, Shielded LP Tree)"]
        V2F -->|cloneContract| V2P
    end

    subgraph V3["FortSwap V3 (Concentrated Liquidity)"]
        V3F["FortSwapV3Factory\n(100/500/3000/10000 bps)"]
        V3P["FortSwapV3Pool\n(Q64.96, Tick Bitmap, Q128.128 Fees)"]
        V3PM["FortSwapV3ShieldedPositionManager\n(FIP-114 L2 Zero-Address Positions)"]
        V3F -->|cloneContract| V3P
        V3PM --> V3P
    end

    subgraph V4["FortSwap V4 (Singleton + Flash Accounting + Hooks)"]
        Math["FortSwapMathEngine\n(Pure Integer Q64.96 + 512-bit mulDiv)"]
        PM["FortSwapV4PoolManager\n(Singleton, unlock() Delta=0, 10-Point IHooks)"]
        Hook["ShieldedDynamicFeeHook\n(Dynamic Volatility LP Fee Override)"]
        V4R["FortSwapV4Router\n(IUnlockCallback, Multi-Hop, Shielded LPs)"]
        V4R -->|unlock / swap / modifyLiquidity| PM
        PM -->|static-call| Math
        PM -->|before/afterSwap| Hook
    end

    V2P <--> Vault
    V3P <--> Vault
    PM <--> Vault
    V4R <--> Vault
```

---

## Universal `FRC-20` / `FRC-34` / Native `FORT` Privacy Model

FortSwap supports **every pair combination** (`FRC-20 / FRC-20`, `FRC-20 / FRC-34`, `FRC-34 / FRC-34`, `FORT / FRC-20`, `FORT / FRC-34`) through **`ShieldedAssetVault`**, which auto-detects each asset standard on-chain via **`FRC-165` (`supportsInterface`)**:

| Kind | Standard | Detection | Custody & Privacy Mechanism |
|---|---|---|---|
| `0` | **Native Shielded `FORT` (via `WFORT`)** | `asset == tag32(0)` rejected directly in Vault/Factory | Wrap native FORT through immutable **`WFORT`** (`contracts/tokens/WFORT.for`, `custody.accept()` / `custody.emitSealedOutput()`, strict `custodyBalance == totalSupply`) so FORT trades identically to `ScopedPermitFRC20` |
| `1` | **Any `FRC-20` (incl. `WFORT`)** | `supportsInterface(0xb03c3088)` (or default) | Exact balance-delta `transferFrom`/`transfer` wrapped into `FIP-114` Level 2 shielded notes (`specs/VAULT-NOTES.md`) |
| `2` | **Escrow-Enabled `FRC-34`** | `supportsInterface(IFRC34Escrow)` | **100% permissionless, zero-steward, zero-user-address**: users STARK-prove `shieldedDepositToEscrow(vault)` and exit either via Vault notes (`swapExactTokensToShieldedClaim` -> `specs/VAULT-NOTES.md`, stronger unlinkability) OR shorter direct token escrow claims (`swapExactTokensToTokenClaim` / `removeLiquidityToClaims` / `withdrawCreditToClaim`, linkable to swap tx) |
| `3` | **Unmodified Legacy `FRC-34`** | `supportsInterface(0x8aca7b37)` (e.g. Maranaia `sPRV`) | `FRC-4634` steward-attested deposit verified against live `IFRC34.isValidRoot(tokenRoot)` with replay-protected `depositNf` & 1-to-1 private redemption claims |

### Domain Separators (`< KOALABEAR_MODULUS = 0x7f00_0001`)

| Constant | Hex | Usage |
|---|---|---|
| `DOM_SPEND_PK` | `0x4654_0101` | `ownerPk = P2Sponge(DOM_SPEND_PK, spendSk)` |
| `DOM_FRC34_OWNER` | `0x4654_3401` | `stealth = P2Sponge(DOM_FRC34_OWNER, ownerPk, tweak)` |
| `DOM_FS_NOTE` | `0x4654_5301` | Multi-asset Vault note: `P2Sponge(DOM_FS_NOTE, domainSep, assetHash, stealth, limbs5(amount), blinding)` |
| `DOM_FS_NF` | `0x4654_5302` | Spend / action nullifier: `P2Sponge(DOM_FS_NF, domainSep, spendSk, cm, ...)` |
| `DOM_FS_LP_V2` | `0x4654_5303` | Shielded V2 LP note commitment in `FortSwapV2Pair.lpNotes` |
| `DOM_FS_POS_V3` | `0x4654_5304` | Shielded V3/V4 concentrated position commitment: `P2Sponge(DOM_FS_POS_V3, domainSep, ownerPk, rangeHash, salt)` |
| `DOM_FS_CLAIM` | `0x4654_5306` | Unlinkable 1-to-1 payout claim: `P2Sponge(DOM_FS_CLAIM, domainSep, claimSecret, claimNonce)` |
| `DOM_FS_CLAIM_NF` | `0x4654_5307` | Claim redemption nullifier: `P2Sponge(DOM_FS_CLAIM_NF, domainSep, claimSecret, claimCommitment)` |
| `DOM_FS_MINT_NF` | `0x4654_5308` | Legacy FRC-34 steward deposit replay nullifier |
| `DOM_FRC2634_SCOPED_SCOPE` | `0x4654_2606` | FRC-2634 scoped permit scope binding `(domainSep, genesisDigest, assetHash, spenderHash, operationHash)` |
| `DOM_FRC2634_SCOPED_NF` | `0x4654_2607` | FRC-2634 single-use scoped permit nullifier `P2Sponge(DOM_FRC2634_SCOPED_NF, domainSep, spendSk, permitDigest)` |
| `DOM_FRC2634_SCOPED_DIGEST` | `0x4654_2608` | FRC-2634 scoped permit digest binding `(scopeHash, tokenOwnerTag, maxAmount, expiryMs, permitNonce)` |

---

## Contract Inventory (All 15 Contracts `<= 65,536 B` Integer-Only `.solid`)

| Contract | Source | FIP-114 L2 Circuits | Role |
|---|---|---|---|
| `WFORT` | `contracts/tokens/WFORT.for` | 1 | Immutable, admin-free Wrapped Native FORT (`IFRC20`, `IFRC20Push`, `IFRC2634ScopedPermit`, `IWFORT`) using `custody.accept()` and `custody.emitSealedOutput()` |
| `ShieldedFRC34Token` | `contracts/tokens/ShieldedFRC34Token.for` | 7 | Canonical `FRC-34` (`0x8aca7b37`) + permissionless `IFRC34Escrow` |
| `TestShieldedFRC34Token` | `contracts/tokens/TestShieldedFRC34Token.for` | 8 | Testnet-only `FRC-34` + `IFRC34Escrow` with fixed-amount, zero-minter-key `shieldedFaucet` circuit |
| `ScopedPermitFRC20` | `contracts/tokens/ScopedPermitFRC20.for` | 1 | Public `FRC-20` (`0xb03c3088`) + **FRC-2634 Scoped Cross-Contract Permit** (`consumeScopedPermitAndCall` -> `IFRC20Receiver.onFRC20Received`) |
| `ShieldedAssetVault` | `contracts/core/ShieldedAssetVault.for` | 9 | Unified multi-asset shielded note tree (`specs/VAULT-NOTES.md`), `poolDisburseToClaim`, `IFRC34EscrowReceiver` opt-in guard, & pool settlement hub |
| `FortSwapV2Pair` | `contracts/v2/FortSwapV2Pair.for` | 3 | Constant-product `x*y=k`, 0.30% fee, UQ112x112 TWAP, flash swaps, `burnTo`, `burnToClaims`, `swapToTokenClaim`, shielded LP Merkle tree |
| `FortSwapV2Factory` | `contracts/v2/FortSwapV2Factory.for` | 0 | Permissionless `FORTCLN1` `cloneContract` V2 pair deployer (rejects raw `tag32(0)`, use `WFORT`) |
| `FortSwapV2Router` | `contracts/v2/FortSwapV2Router.for` | 1 (`depositFRC20WithTagProof`) | Atomic V2 router (`constructor(factory, vault, wfort)`): `WFORT` native wrap/unwrap (`addLiquidityFORT`, `swapExactTokensForFORT`, `removeLiquidityFORT`, `withdrawCreditAsFORT`), shorter FRC-34 claim exits (`swapExactTokensToTokenClaim`, `removeLiquidityToClaims`, `withdrawCreditToClaim`, `depositCommitmentFor`), and 5 documented `onFRC20Received` payloads (`32B`, `104B`, `105B`, `201B`, `1439B`) |
| `FortSwapV3Pool` | `contracts/v3/FortSwapV3Pool.for` | 0 | Q64.96 concentrated liquidity, 256-bit tick bitmap, multi-tick crossing, Q128.128 fee growth, TWAP |
| `FortSwapV3Factory` | `contracts/v3/FortSwapV3Factory.for` | 0 | Permissionless `FORTCLN1` `cloneContract` V3 pool deployer (`100`/`500`/`3000`/`10000` bps) |
| `FortSwapV3ShieldedPositionManager` | `contracts/v3/FortSwapV3ShieldedPositionManager.for` | 3 | Zero-`caller-tag` unified shielded V3 position mint/burn/collect across all pools |
| `FortSwapMathEngine` | `contracts/v4/FortSwapMathEngine.for` | 0 | Pure stateless integer-only 512-bit `mulDiv`, `TickMath`, and `SwapMath` |
| `FortSwapV4PoolManager` | `contracts/v4/FortSwapV4PoolManager.for` | 0 | Singleton V4 PoolManager, `unlock()` flash accounting (`nonzeroDeltaCount == 0`), 10-point `IHooks`, dynamic fees, `donate`, ERC-6909 claims |
| `ShieldedDynamicFeeHook` | `contracts/v4/hooks/ShieldedDynamicFeeHook.for` | 0 | Reference `IHooks` implementation with dynamic volatility LP fee overrides |
| `FortSwapV4Router` | `contracts/v4/FortSwapV4Router.for` | 1 | `IUnlockCallback` router for single-hop, 2-hop flash-accounted swaps, donations & shielded V4 LPs |

---

## Build & Test

### 1. Compile All 13 Contracts (`forc`)

```bash
./scripts/build.sh
```

Verifies every `.solid` artifact is strictly `<= 65,536` bytes, integer-only, and outputs FIP-4 ABIs, V7 slot layouts, and pinned `FTL2DS01` ZK circuit manifests into `out/`.

### Important Integration Notes for Fortitude Wallets & dApps

- **`block.timestamp` is in milliseconds (`ms`):** All router deadlines (`deadlineMs`) and V2/V3 TWAP cumulative price timestamps use Fortitude's native millisecond epoch timestamp (`Date.now() + offsetMs`), NOT Ethereum seconds.
- **Per-Contract Scoped Caller Tags (`Poseidon2-16(spend_sk, contract)`):** A wallet's `msg.sender` on `TokenA` differs from its `msg.sender` on `ShieldedAssetVault` and `FortSwapV2Router`. Do **not** call `approve(vault)` + `depositDirectToPool` directly from a wallet. Instead:
  - **Recommended for `ScopedPermitFRC20` tokens (Zero `approve()`, Single-Tx Atomic):** Sign an **FRC-2634 Scoped Cross-Contract Permit** in Honeypot (`honeypot_create_permit_link` / `fort_signScopedPermit`) and invoke `ScopedPermitFRC20.consumeScopedPermitAndCall(...)`. The Plonky3 STARK proof verifies at top level (bypassing FortVM's 64 KiB subcall cap) and atomically delivers `IFRC20Receiver(spender).onFRC20Received(owner, amount, callbackData)` with `operationHash == Poseidon2(callbackData)`:
    - **32-byte `callbackData` (`targetPool`)** -> atomic `ShieldedAssetVault` direct pool deposit or `FortSwapV2Router` credit.
    - **104-byte `callbackData` (`tokenOut(32) || to(32) || amountOutMin(32) || deadlineMs(8)`)** -> single-tx atomic `FortSwapV2Router` swap directly to the recipient's per-token scoped tag!
  - **For unmodified legacy `FRC-20` tokens:** Use **`FortSwapV2Router`** (`depositFRC20WithTagProof`, or `onFRC20Received` push via `IFRC20Push.transferAndCall`, or `depositFRC34Escrow`), which holds per-user backed credit and executes atomic front-run-safe `addLiquidity`, `removeLiquidity(..., toA, toB, deadlineMs)` (sending each token to its own per-token wallet tag via `FortSwapV2Pair.burnTo(to0, to1)`!), and `swapExactTokensForTokens` / `swapExactTokensToShieldedClaim`.
  - Or call **`ShieldedAssetVault.shieldDepositFRC20WithTagProof`** / **`depositDirectToPoolFRC20WithTagProof`** / **`onFRC20Received`**.
- **Depositor-Bound FRC-34 Escrow (Anti-Front-Running):** `ShieldedFRC34Token.shieldedDepositToEscrow` binds a unique `depositCommitment` inside its ZK-STARK proof (`escrowDepositAmount[targetContract][depositCommitment]`), and `ShieldedAssetVault` only credits escrow via `shieldDepositFRC34Escrow` (proving knowledge of `(depositSecret, depositNonce)`) or `depositDirectToPoolFRC34Escrow` (bound to `(pool, msg.sender, depositNonce)`). Uncredited FRC-34 escrow can never be claimed by third parties.
- **Warning against two-step V2 Pair funding:** Never fund `FortSwapV2Pair` in one transaction and call `mint`/`swap` in a separate transaction — always route atomically through **`FortSwapV2Router`**.

### Privacy Model & AMM Threat Model

- **FRC-20 pairs are public by design:** Even when wrapped through `ShieldedAssetVault`, public FRC-20 balances mean token-side debits and vault-side credits can still be correlated by amount and timing. Use **FRC-34** tokens as the default experience when privacy is required.
- **Shielded AMM metadata leakage:** Even on the fully note-in / note-out FRC-34 shielded path (where zero wallet addresses appear in calldata, storage, or events), constant-product / concentrated-liquidity AMMs inherently expose:
  - **Trade size & direction** via public pool reserve deltas and tick updates.
  - **Timing & fee metadata**, plus **small anonymity sets** in thin pools.
  - Production dApps requiring stronger metadata resistance should pair FortSwap with **FIP-103 relayers/paymasters** (so fee payment does not link callers), padded/fixed-denomination trade sizes where practical, or per-block batch settlement.

### 2. Run Standalone `forc test` Unit Suite (Zero Rust / Zero Devnet Required)

With `forc v0.8.4+` installed from the public Fortitude GitHub Releases or `ghcr.io/grexie/fortitude:v0.8.4`, run in-process `FortVm` unit tests in under 1 ms:

```bash
forc test contracts/test/FortSwapMathTest.for
```

### 3. Run Full `FortVm` + Real Plonky3 KoalaBear ZK-STARK End-to-End Suite

```bash
cd tests
cargo test --release --test fortswap_e2e -- --nocapture
```

The test suite executes real Plonky3 KoalaBear `Fip114L2Air` STARK proofs inside `FortVm` with **genuine per-contract scoped caller tags (`Poseidon2-16(spend_sk, contract)`)** across all 7 scenarios:
1. Exact `TickMath` boundaries/round-trips and 512-bit `mulDiv` / `mulDivRoundingUp`
2. `ShieldedAssetVault` auto-detection & shielded round-trips for `FRC-20`, `FRC-34Escrow`, and unmodified Legacy `FRC-34` (using genuine per-contract wallet tags)
3. Full **V2** `FORTCLN1` pair creation, shielded LP mint/burn, 0.30% k-invariant enforcement, and shielded swaps on an `FRC-20 / FRC-34` pair
4. Full **V3** `FORTCLN1` pool creation, zero-`caller-tag` `FortSwapV3ShieldedPositionManager`, overlapping ranges, multi-tick crossing, replay-nullifier rejection, and shielded fee collection
5. Full **V4** Singleton `PoolManager` with `ShieldedDynamicFeeHook` dynamic fee overrides, **2-hop flash-accounted shielded swap (`FRC-20 -> FRC-34 -> FRC-34`)** with exact zero net deltas, shielded V4 LP modification, and `donate`
6. Per-contract scoped wallet tag proofs, `FortSwapV2Router` atomic liquidity/burn/swap (`burnTo(to0, to1)`), and depositor-bound FRC-34 escrow anti-theft checks
7. **FRC-2634 Scoped Cross-Contract Permits (`ScopedPermitFRC20`)**: zero-`approve()` atomic `ShieldedAssetVault` deposit, single-tx atomic `FortSwapV2Router` swap (`104 B` callback), and negative reverts on replay nullifier, tampered recipient/callback, and expiry!

---

## Security Posture

- **Reference Implementation Notice:** Designed for engineering validation on Fortitude Maranaia Testnet (Chain `4314`) and ecosystem reference prior to independent external smart-contract and cryptographic auditing.
- **Zero Floating-Point Opcodes:** Every fixed-point calculation (`Q64.96`, `Q112`, `Q128.128`, 512-bit `mulDiv`, Babylonian `sqrt`) uses checked/explicit-unchecked deterministic integer arithmetic passing `FortVm`'s validation gate.
- **Cross-Contract & Cross-Chain Replay Protection:** Every `FIP-114` Level 2 circuit binds `domainSeparator = Poseidon2Compress(Poseidon2(this.address), Poseidon2(chainId))`, unique nullifiers, and `auxHash == crypto.poseidon2(encryptedNotes)`.
- **Slippage-Immune Zero-Dust Swaps:** `swapToShieldedClaim` / `takeToShieldedClaim` emit exact realized `amountOut` into 1-to-1 unique `claimCommitment`s redeemed via `shieldedClaimToNote` so concurrent pool movement inside `minAmountOut` never invalidates a user's STARK proof.

---

## Maranaia Testnet (Chain `4314`) Deployment

See [`deployments/maranaia-4314.json`](deployments/maranaia-4314.json) for full code hashes, init transactions, and metadata.

### Live Maranaia Testnet Deployments (`Chain 4314`, `v0.8.3` / Protocol V14)

| Contract | Address | Size | L2 Circuits | Fortscan |
|---|---|---:|---:|---|
| **ShieldedAssetVault** | `fort1vnfamy4cv55q5gwfkeutswpatn7zhsa0yrhp7rsch2pw3qy85r7q2eh0vq` | `47,468 B` | 6 | [View](https://fortscan.grexie.com/testnet-maranaia/contract/fort1vnfamy4cv55q5gwfkeutswpatn7zhsa0yrhp7rsch2pw3qy85r7q2eh0vq) |
| **FortSwapMathEngine** | `fort1vgd0sx0yvwrws50ey46k2evy3d9p8ntp5cty9lkzs7at88ssfzmshnq8mk` | `26,035 B` | 0 | [View](https://fortscan.grexie.com/testnet-maranaia/contract/fort1vgd0sx0yvwrws50ey46k2evy3d9p8ntp5cty9lkzs7at88ssfzmshnq8mk) |
| **FortSwapV2Pair (Impl)** | `fort19rxdc8ecmq3gfty36yjzmzgfnfse4e4kksf8ean5ljy5r0kpjkeskclehl` | `51,300 B` | 3 | [View](https://fortscan.grexie.com/testnet-maranaia/contract/fort19rxdc8ecmq3gfty36yjzmzgfnfse4e4kksf8ean5ljy5r0kpjkeskclehl) |
| **FortSwapV2Factory** | `fort1urv2lvumxc7x0kp4n7m3mz5ajw8y97yct0r9jsyecqcrml7e500shsdwpv` | `16,737 B` | 0 | [View](https://fortscan.grexie.com/testnet-maranaia/contract/fort1urv2lvumxc7x0kp4n7m3mz5ajw8y97yct0r9jsyecqcrml7e500shsdwpv) |
| **FortSwapV3Pool (Impl)** | `fort19zkfvckvceq2fst7e25nsq5rp8704ja4gdspp22jjg3mmltk69qsf9wdg5` | `56,659 B` | 0 | [View](https://fortscan.grexie.com/testnet-maranaia/contract/fort19zkfvckvceq2fst7e25nsq5rp8704ja4gdspp22jjg3mmltk69qsf9wdg5) |
| **FortSwapV3Factory** | `fort1772r025jsmr79hy4kw38tgwgmmghkskwt3nxhn8tfk9fjjvp2sgqatwstk` | `16,966 B` | 0 | [View](https://fortscan.grexie.com/testnet-maranaia/contract/fort1772r025jsmr79hy4kw38tgwgmmghkskwt3nxhn8tfk9fjjvp2sgqatwstk) |
| **FortSwapV3ShieldedPositionManager** | `fort1jahfw50xye56fc8nv3tkt7gngkxnmfu55289hvd7j04g6awq8j9sgpd5eu` | `23,589 B` | 3 | [View](https://fortscan.grexie.com/testnet-maranaia/contract/fort1jahfw50xye56fc8nv3tkt7gngkxnmfu55289hvd7j04g6awq8j9sgpd5eu) |
| **FortSwapV4PoolManager (Singleton)** | `fort1q3jzx6chg58jxsf86tkcs5zvw8k0jpcdtqeqms24346kpk49x4ds7mc6n0` | `60,768 B` | 0 | [View](https://fortscan.grexie.com/testnet-maranaia/contract/fort1q3jzx6chg58jxsf86tkcs5zvw8k0jpcdtqeqms24346kpk49x4ds7mc6n0) |
| **ShieldedDynamicFeeHook** | `fort1rmnqp3n5vj6cp47lv22ca6kkeghazx2leherdajdmfqp8fp4jwdqprmdz6` | `21,053 B` | 0 | [View](https://fortscan.grexie.com/testnet-maranaia/contract/fort1rmnqp3n5vj6cp47lv22ca6kkeghazx2leherdajdmfqp8fp4jwdqprmdz6) |
| **FortSwapV4Router** | `fort12wq54hyutarr0tlv8jdsgsna4yjmyjetlf0m42esd0alhr67v8usu6mt0h` | `39,138 B` | 1 | [View](https://fortscan.grexie.com/testnet-maranaia/contract/fort12wq54hyutarr0tlv8jdsgsna4yjmyjetlf0m42esd0alhr67v8usu6mt0h) |
| **ShieldedFRC34Token (`sUSD`)** | `fort1vl43g9uvdm5ru8d7mcztx37rprp0gwj02kwynu9x4jk5yryt5ktsdqyec0` | `38,504 B` | 7 | [View](https://fortscan.grexie.com/testnet-maranaia/contract/fort1vl43g9uvdm5ru8d7mcztx37rprp0gwj02kwynu9x4jk5yryt5ktsdqyec0) |

#### Live Reference Pools (`tFRC20` FRC-20 / `sUSD` FRC-34+Escrow)

- **V2 Cloned Pair (`FORTCLN1`):** `fort1nrzkxyk74k67wmdqjfwqx5hhqt0dhvq3alh09medah5lujdxqxws63w3r7` ([Fortscan](https://fortscan.grexie.com/testnet-maranaia/contract/fort1nrzkxyk74k67wmdqjfwqx5hhqt0dhvq3alh09medah5lujdxqxws63w3r7))
- **V3 Cloned Pool (`30 bps` / `tickSpacing = 60`):** `fort17s58k86nmq7h3xmvdze4trx2cuwm07tue6u2fnm42e3jukuj4nysv6suqn` ([Fortscan](https://fortscan.grexie.com/testnet-maranaia/contract/fort17s58k86nmq7h3xmvdze4trx2cuwm07tue6u2fnm42e3jukuj4nysv6suqn))
- **V4 Singleton Pool (`DYNAMIC_FEE_FLAG` + `ShieldedDynamicFeeHook`):** `poolId = 0xdf7b62ca192a9063659606a78d46c5ab87a2c19f9f49c948958c8870b7fdd783` ([Init Tx](https://fortscan.grexie.com/testnet-maranaia/tx/71346b47ae8e38b231944b100f007a0552a63a48c161bb0f1ae2072f928d70bb))
