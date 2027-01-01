# FortSwap RI — Shielded Uniswap V2 / V3 / V4 Reference Implementation for Fortitude

**FortSwap RI** is the canonical open-source reference implementation of **Shielded Uniswap V2, V3, and V4** written in **Forlica (`.for`)** for the **Fortitude (`FORT`)** deterministic integer-only Solid Wasm blockchain (`wasm32-wasip2`, Protocol V18 / `v0.9.5`).

Every contract compiles cleanly via `forc >= 0.9.4 --storage slots` to **`<= 65,536` bytes (`64 KiB`, well within Protocol `V18`'s `128 KiB` deploy cap)** with **zero floating-point opcodes**, native **`tag40` (`ft1...` Base36)** / `bytes40` / `address` caller-tag safety, **post-quantum Plonky3 KoalaBear + Poseidon2-16 `FIP-114` Level 2 ZK-STARKs**, **`FORTCLN1` factory cloning**, and universal settlement across **any `FRC-20`, `FRC-34`, or wrapped native `FORT` (`WFORT`, `FIP-115`) pair**.

---

## Architecture Overview

```mermaid
flowchart TB
    subgraph Assets["Universal Pair Assets (Auto-Detected via FRC-165)"]
        FORT["Wrapped Native FORT (WFORT)\n(FIP-115 Custody; raw address(0) rejected)"]
        FRC20["Any FRC-20 Token\n(0x4b0d7034, tag40)"]
        FRC34E["Any Escrow FRC-34 Token\n(0x8aca7b37 + IFRC34Escrow)"]
        FRC34L["Legacy FRC-34 (0x8aca7b37)\n(Detected Kind 3; Rejected — Upgrade to IFRC34Escrow)"]
    end

    Vault["ShieldedAssetVault\n(FIP-114 L2 Multi-Asset Merkle Tree + Intent-Bound Pool Funding + Scoped Unlinkable Claims)"]

    FORT --> Vault
    FRC20 --> Vault
    FRC34E --> Vault

    subgraph V2["FortSwap V2 (Constant Product)"]
        V2F["FortSwapV2Factory\n(FORTCLN1 Clone, Opt-In feeTo)"]
        V2P["FortSwapV2Pair\n(512-bit x*y=k, 0.30%, TWAP, Shielded LP Tree)"]
        V2F -->|cloneContract| V2P
    end

    subgraph V3["FortSwap V3 (Concentrated Liquidity)"]
        V3F["FortSwapV3Factory\n(100/500/3000/10000 pips = 1/5/30/100 bps)"]
        V3P["FortSwapV3Pool\n(Q64.96, Tick Bitmap, Q128.128 Fees, ms TWAP)"]
        V3PM["FortSwapV3ShieldedPositionManager\n(FIP-114 L2 Zero-Address Positions)"]
        V3F -->|cloneContract| V3P
        V3PM --> V3P
    end

    subgraph V4["FortSwap V4 (Singleton + Flash Accounting + Hooks)"]
        Math["FortSwapMathEngine\n(Pure Integer Q64.96 + 512-bit mulDiv)"]
        PM["FortSwapV4PoolManager\n(Singleton, Isolated unlock() Deltas, 10-Point IHooks)"]
        Hook["ShieldedDynamicFeeHook\n(Time-Decaying Dynamic LP Fee Override)"]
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
| `0` | **Native Shielded `FORT` (via `WFORT`)** | `asset == address(0)` rejected directly in Vault & V2/V3/V4 Factories | Wrap native FORT through immutable **`WFORT`** (`contracts/tokens/WFORT.for`, `custody.accept()` / `custody.emitSealedOutput()`, solvency `custodyBalance >= totalSupply`, `IFRC20 = 0x4b0d7034`) so FORT trades identically to `ScopedPermitFRC20` |
| `1` | **Any `FRC-20` (incl. `WFORT`)** | `supportsInterface(0x4b0d7034)` (or default) | Exact balance-delta `transferFrom`/`transfer` (`tag40` / `ft1...` checksum-enforced) wrapped into `FIP-114` Level 2 shielded notes (`specs/VAULT-NOTES.md`) |
| `2` | **Escrow-Enabled `FRC-34`** | `supportsInterface(IFRC34Escrow)` | **100% permissionless, zero-steward, zero-user-address**: users STARK-prove `shieldedDepositToEscrow(vault)` (receiver opt-in enforced, `(targetContract, depositCommitment)` and `(fromContract, claimCommitment)` namespaced) and exit via Vault notes (`*ToShieldedClaim`, B3 unlinkable) OR shorter direct token escrow claims (`*ToTokenClaim`, B6 linkable to swap tx) |
| `3` | **Unmodified Legacy `FRC-34`** | `supportsInterface(0x8aca7b37)` (e.g. Maranaia `sPRV`) | Accurately detected by `assetKind()` as kind `3` and **rejected on Vault custody entry/exit** (no centralized steward bridge, eliminating custodial trust and double-withdrawal risk; tokens must implement `IFRC34Escrow` for permissionless AMM custody) |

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
| `DOM_FS_CLAIM_NF` | `0x4654_5307` | Scoped claim redemption nullifier: `P2Sponge(DOM_FS_CLAIM_NF, domainSep, claimSecret, fromContractHash, [assetHash,] claimCommitment)` |
| `DOM_FS_ESC_DEP` | `0x4654_5309` | Depositor-bound FRC-34 escrow deposit commitment |
| `DOM_FS_ESC_DEP_NF` | `0x4654_530A` | Depositor-bound FRC-34 escrow deposit consumption nullifier |
| `DOM_ROUTER_TAG_NF` | `0x4654_5201` | Single-use `FortSwapV2Router.depositFRC20WithTagProof` nullifier (`domainSep`, `spendSk`, `depositNonce`) |
| `DOM_FRC2634_SCOPED_SCOPE` | `0x4654_2606` | FRC-2634 scoped permit scope binding `(domainSep, genesisDigest, assetHash, spenderHash, operationHash)` |
| `DOM_FRC2634_SCOPED_NF` | `0x4654_2607` | FRC-2634 single-use scoped permit nullifier `P2Sponge(DOM_FRC2634_SCOPED_NF, domainSep, spendSk, permitDigest)` |
| `DOM_FRC2634_SCOPED_DIGEST` | `0x4654_2608` | FRC-2634 scoped permit digest binding `(scopeHash, tokenOwnerTag, maxAmount, expiryMs, permitNonce)` |

---

## Contract Inventory (All 15 Contracts `<= 65,536 B` Integer-Only `.solid`)

| Contract | Source | FIP-114 L2 Circuits | Role |
|---|---|---|---|
| `WFORT` | `contracts/tokens/WFORT.for` | 1 | Immutable, admin-free Wrapped Native FORT (`IFRC20 = 0x4b0d7034`, `IFRC20Push = 0x5c766278`, `IFRC2634ScopedPermit = 0x3d5937a6`, `IWFORT`) using `custody.accept()` and `custody.emitSealedOutput()` with `custodyBalance >= totalSupply` solvency |
| `ShieldedFRC34Token` | `contracts/tokens/ShieldedFRC34Token.for` | 7 | Canonical `FRC-34` (`0x8aca7b37`) + permissionless `IFRC34Escrow` with opt-in receiver checks and `(fromContract, claimCommitment)` / `(targetContract, depositCommitment)` namespacing |
| `TestShieldedFRC34Token` | `contracts/tokens/TestShieldedFRC34Token.for` | 8 | Testnet-only `FRC-34` + `IFRC34Escrow` with capped (`maxFaucetSupply`), fixed-amount, zero-minter-key `shieldedFaucet` circuit |
| `ScopedPermitFRC20` | `contracts/tokens/ScopedPermitFRC20.for` | 1 | Public `FRC-20` (`0x4b0d7034`, `tag40`) + **FRC-2634 Scoped Cross-Contract Permit** (`0x3d5937a6`, `consumeScopedPermitAndCall` -> `IFRC20Receiver.onFRC20Received(bytes40,uint256,bytes)`) |
| `ShieldedAssetVault` | `contracts/core/ShieldedAssetVault.for` | 7 | Unified multi-asset shielded note tree (`specs/VAULT-NOTES.md`, `genesisHash`-bound `domainSeparator`), `nonReentrant`, single-use intent-bound MEV-safe pool funding (`shieldedFundPool`, `consumeBoundFunding`, `refundExpiredBoundFunding` scoped under `address(boundFundingKey)`), `claimAmount`/`claimAsset`, scoped `(fromPool, claimCommitment)` claims, & `poolDisburseToClaim` |
| `FortSwapV2Pair` | `contracts/v2/FortSwapV2Pair.for` | 3 | 512-bit constant-product `x*y=k`, 0.30% fee, UQ112x112 TWAP, `IFRC20Push` (`0x5c766278`), flash swaps, `burnTo`, `burnToClaims`, `swapToTokenClaim`, shielded LP Merkle tree with circuit-bound slippage & deadlines |
| `FortSwapV2Factory` | `contracts/v2/FortSwapV2Factory.for` | 0 | Permissionless `FORTCLN1` `cloneContract` V2 pair deployer (rejects raw `address(0)`, enforces `IFortSwapV2FeeReceiver` opt-in on `setFeeTo`) |
| `FortSwapV2Router` | `contracts/v2/FortSwapV2Router.for` | 1 (`depositFRC20WithTagProof`) | Atomic V2 router (`constructor(factory, vault, wfort)`): `WFORT` native wrap/unwrap (`addLiquidityFORT`, `swapExactTokensForFORT`, `removeLiquidityFORT`, `withdrawCreditAsFORT`), shorter FRC-34 claim exits (`swapExactTokensToTokenClaim`, `removeLiquidityToClaims`, `withdrawCreditToClaim`, `depositCommitmentFor`), LP push deposits (`pair.transferAndCall`), `nonReentrant` guard, and 4 safe `onFRC20Received` payloads (`40B`, `112B`, `105B`, `1920B` modes 4/5; Mode 3 removed) |
| `FortSwapV3Pool` | `contracts/v3/FortSwapV3Pool.for` | 0 | Q64.96 concentrated liquidity, 256-bit tick bitmap with `maxLiquidityPerTick` & deferred tick clearing, Q128.128 fee growth, millisecond `int128` TWAP, `collectTo`, `collectToTokenClaims`, `swapToTokenClaim` |
| `FortSwapV3Factory` | `contracts/v3/FortSwapV3Factory.for` | 0 | Permissionless `FORTCLN1` `cloneContract` V3 pool deployer rejecting raw `address(0)` (fee tiers in millionths / pips: `100` = 0.01% / 1 bp, `500` = 0.05% / 5 bps, `3000` = 0.30% / 30 bps, `10000` = 1.00% / 100 bps) |
| `FortSwapV3ShieldedPositionManager` | `contracts/v3/FortSwapV3ShieldedPositionManager.for` | 3 | Zero-`caller-tag` unified shielded V3 position mint/burn/collect across all pools with circuit-bound `liquidity`, requested amounts, slippage, and `deadlineMs` |
| `FortSwapMathEngine` | `contracts/v4/FortSwapMathEngine.for` | 0 | Pure stateless integer-only 512-bit `mulDiv`, `TickMath`, and `SwapMath` (fee pips strictly `< 1_000_000`) |
| `FortSwapV4PoolManager` | `contracts/v4/FortSwapV4PoolManager.for` | 0 | Singleton V4 PoolManager rejecting raw `address(0)`, isolated `(msg.sender, currency)` flash accounting (`nonzeroDeltaCount == 0`), per-pool `poolBusy` reentrancy guard, deferred tick clearing, 10-point `IHooks`, dynamic fees (`< 1_000_000` pips), `donate`, `takeToTokenClaim`, ERC-6909 claims |
| `ShieldedDynamicFeeHook` | `contracts/v4/hooks/ShieldedDynamicFeeHook.for` | 0 | Reference `IHooks` implementation with bounded, time-decaying dynamic LP fee overrides (millionths / pips) |
| `FortSwapV4Router` | `contracts/v4/FortSwapV4Router.for` | 1 | `IUnlockCallback` router for intent-bound single-hop & 2-hop flash-accounted swaps, donations & fully circuit-bound shielded V4 LPs |

---

## Build & Test

### 1. Compile All 15 Contracts (`forc >= 0.9.4`)

Requires **`forc >= 0.9.4`** (for native `tag40` / `bytes40` / `address`, `noteset`, `function ... external shielded`, and `custody.emitSealedOutput` in `WFORT`). `scripts/build.sh` fails early if an older `forc` is detected.

```bash
./scripts/build.sh
```

Verifies every `.solid` artifact is strictly `<= 65,536` bytes, integer-only, and outputs FIP-4 ABIs, V7 slot layouts, and pinned `FTL2DS01` ZK circuit manifests into `out/`.

### Important Integration Notes for Fortitude Wallets & dApps

- **`block.timestamp` is in milliseconds (`ms`):** All router deadlines (`deadlineMs`), tag-proof expiries (`expiryMs`), bound funding refund timers (`refundAfterMs`), and V2/V3 TWAP cumulative price timestamps use Fortitude's native millisecond epoch timestamp (`Date.now() + offsetMs`), NOT Ethereum seconds.
- **V3 & V4 Fee Units (`pips` / millionths, denominator `1_000_000`):** Fee integers `100`, `500`, `3000`, `10000` represent `0.01%` (`1 bp`), `0.05%` (`5 bps`), `0.30%` (`30 bps`), and `1.00%` (`100 bps`) respectively, strictly `< 1_000_000`.
- **Per-Contract Scoped Caller Tags (`Poseidon2-16(spend_sk, contract)`):** A wallet's `msg.sender` on `TokenA` differs from its `msg.sender` on `ShieldedAssetVault` and `FortSwapV2Router`. Do **not** call `approve(vault)` + `depositDirectToPool` directly from a wallet. Instead:
  - **Recommended for `ScopedPermitFRC20` / `WFORT` tokens (Zero `approve()`, Single-Tx Atomic):** Sign an **FRC-2634 Scoped Cross-Contract Permit** in Honeypot (`honeypot_create_permit_link` / `fort_signScopedPermit`) and invoke `consumeScopedPermitAndCall(...)`. The Plonky3 STARK proof verifies at top level (bypassing FortVM's 64 KiB subcall cap) and atomically delivers `IFRC20Receiver(spender).onFRC20Received(owner, amount, callbackData)` with `operationHash == Poseidon2(callbackData)`:
    - **40-byte `callbackData` (`tag40 beneficiary`)** -> atomic `FortSwapV2Router` user credit (`userCredit[beneficiary][token]`, checksum-verified against Router, followed by `addLiquidity` / `addLiquidityFORT` by `msg.sender == beneficiary`). *(Rejected by `ShieldedAssetVault.onFRC20Received`: unbound pool pushes are permanently disabled to prevent front-running.)*
    - **104-byte `callbackData`** -> intent-bound `ShieldedAssetVault` pool funding (`address targetPool, bytes32 intentHash, bytes32 refundClaim, uint64 refundAfterMs` — the sole callback layout accepted by `ShieldedAssetVault.onFRC20Received`).
    - **112-byte `callbackData`** -> single-tx atomic `FortSwapV2Router` direct swap (`address tokenOut, bytes40 to, uint256 minOut, uint64 deadlineMs`).
    - **105-byte `callbackData`** -> single-tx atomic `FortSwapV2Router` swap to B6 token claim (`mode=1`) or B3 Vault claim (`mode=2`).
    - **1920-byte `callbackData`** -> single-tx atomic `FortSwapV2Router` token -> native FORT swap+unwrap (`mode=4` persistent excess credit or exact payout; `mode=5` ephemeral-safe Vault claim excess refund) using canonical `1,813`-byte `ML-KEM-1024` sealed envelopes.
  - **For unmodified legacy `FRC-20` tokens:** Use **`FortSwapV2Router.depositFRC20WithTagProof`** (domain-separated by `this.address`, `chainId`, `genesisHash`, single-use `depositNf`, `expiryMs`) or **`ShieldedAssetVault.shieldDepositFRC20WithTagProof`** (with `expiryMs`) + intent-bound **`shieldedFundPool`**.
- **MEV-Safe Intent-Bound Shielded Pool Funding (`SWAP-005`):** Two-transaction shielded V2 Pair, V3 Pool, and V4 Router flows fund `ShieldedAssetVault.shieldedFundPool(..., intentHash, refundClaim, refundAfterMs)` (or `depositDirectToPoolFRC34EscrowBound`), locking funds exclusively to the exact Tx 2 intent hash (`claimCommitment`, slippage bounds, pool, direction). Unrelated callers cannot front-run or sweep pre-funded balances; any mint over-funding surplus automatically refunds to `refundClaim`, and expired intents recover permissionlessly via `refundExpiredBoundFunding`.
- **Depositor-Bound & Namespaced FRC-34 Escrow (`SWAP-009`):** `ShieldedFRC34Token.shieldedDepositToEscrow` enforces `IFRC34EscrowReceiver(targetContract).acceptsFRC34Escrow()`, namespaces deposits by `(targetContract, depositCommitment)` and claims by `(fromContract, claimCommitment)`, and binds `fromContractHash` in `shieldedClaimFromEscrow`.

### Privacy Model & AMM Threat Model

- **FRC-20 pairs are public by design:** Even when wrapped through `ShieldedAssetVault`, public FRC-20 balances mean token-side debits and vault-side credits can still be correlated by amount and timing. Use **FRC-34** tokens as the default experience when privacy is required.
- **Shielded AMM metadata leakage:** Even on the fully note-in / note-out FRC-34 shielded path (where zero wallet addresses appear in calldata, storage, or events), constant-product / concentrated-liquidity AMMs inherently expose:
  - **Trade size & direction** via public pool reserve deltas, tick updates, and event amounts.
  - **Timing & fee metadata**, plus **small anonymity sets** in thin pools.
  - **Static V3/V4 `positionCommitment` linkage** across repeated mint/burn/collect events on the same position (rotate `positionSalt` on re-entry to break cross-position linkage).
  - **B6 (`*ToTokenClaim`) vs B3 (`*ToShieldedClaim`) linkability:** B6 exits open a token-level escrow claim directly in the swap/burn tx (linking swap to claim); privacy-conscious wallets should default to **B3 Vault notes** (`specs/VAULT-NOTES.md`, `FSV\x02` `1,716`-byte `ML-KEM-1024` encrypted slots) with split denominations and **FIP-103 relayers/paymasters**.

### 2. Run Standalone `forc test` Unit Suite (Zero Rust / Zero Devnet Required)

With `forc >= 0.9.4` installed from the public Fortitude GitHub Releases or `ghcr.io/grexie/fortitude:v0.9.5`, run in-process `FortVm` unit tests in under 1 ms:

```bash
forc test -I contracts contracts/test/FortSwapMathTest.for
```

### 3. Run Full `FortVm` + Real Plonky3 KoalaBear ZK-STARK End-to-End Suite

```bash
cargo test --manifest-path tests/Cargo.toml --locked
```

> **Toolchain / Lockfile Baseline (`Codex SWAP-02`):** `tests/Cargo.lock` pins the hardened `fort` (`v0.9.5` / Protocol V18) and `solid-wasm` workspace crates with `default` features (`deploy`) on Rust stable (`edition = "2021"`).

The test suite executes real Plonky3 KoalaBear `Fip114L2Air` STARK proofs inside `FortVm` with **genuine per-contract scoped caller tags (`Poseidon2-16(spend_sk, contract)`)** across all 7 scenarios:
1. Exact `TickMath` boundaries/round-trips and 512-bit `mulDiv` / `mulDivRoundingUp`
2. `ShieldedAssetVault` auto-detection & shielded round-trips for `FRC-20`, `FRC-34Escrow`, and unmodified Legacy `FRC-34` (using genuine per-contract wallet tags)
3. Full **V2** `FORTCLN1` pair creation, shielded LP mint/burn, 0.30% k-invariant enforcement, and shielded swaps on an `FRC-20 / FRC-34` pair
4. Full **V3** `FORTCLN1` pool creation, zero-`caller-tag` `FortSwapV3ShieldedPositionManager`, overlapping ranges, multi-tick crossing, replay-nullifier rejection, and shielded fee collection
5. Full **V4** Singleton `PoolManager` with `ShieldedDynamicFeeHook` dynamic fee overrides, **2-hop flash-accounted shielded swap (`FRC-20 -> FRC-34 -> FRC-34`)** with exact zero net deltas, shielded V4 LP modification, and `donate`
6. Per-contract scoped wallet tag proofs, `FortSwapV2Router` atomic liquidity/burn/swap (`burnTo(to0, to1)`), and depositor-bound FRC-34 escrow anti-theft checks
7. **FRC-2634 Scoped Cross-Contract Permits (`ScopedPermitFRC20`)**: zero-`approve()` intent-bound `ShieldedAssetVault` pool funding (`104 B` callback; legacy unbound push rejected), single-tx atomic `FortSwapV2Router` swap (`112 B` callback with `bytes40 to`), and negative reverts on replay nullifier, tampered recipient/callback, and expiry!

---

## Security Posture

- **Reference Implementation Notice:** Designed for engineering validation on Fortitude Maranaia Testnet (Chain `4314`) and ecosystem reference prior to independent external smart-contract and cryptographic auditing.
- **Zero Floating-Point Opcodes:** Every fixed-point calculation (`Q64.96`, `Q112`, `Q128.128`, 512-bit `mulDiv`, Babylonian `sqrt`) uses checked/explicit-unchecked deterministic integer arithmetic passing `FortVm`'s validation gate.
- **Cross-Contract, Cross-Chain & Cross-Genesis Replay Protection:** Every `FIP-114` Level 2 circuit binds `domainSeparator` (`Poseidon2Compress(Poseidon2Compress(Poseidon2(this.address), Poseidon2(chainId)), Poseidon2(genesisHash))` across `WFORT`, `ScopedPermitFRC20`, `FortSwapV2Router`, `FortSwapV2Factory`/`FortSwapV2Pair`, `FortSwapV3ShieldedPositionManager`, `FortSwapV4Router`, `ShieldedAssetVault`, `ShieldedFRC34Token`, and `TestShieldedFRC34Token`), unique nullifiers, and `auxHash == crypto.poseidon2(encryptedNotes)`.
- **Slippage-Immune Zero-Dust Swaps:** `swapToShieldedClaim` / `takeToShieldedClaim` emit exact realized `amountOut` into 1-to-1 unique `claimCommitment`s redeemed via `shieldedClaimToNote` so concurrent pool movement inside `minAmountOut` never invalidates a user's STARK proof.

---

## Historical Maranaia Testnet (`Chain 4314`) Deployment — Archived (`v0.8.7`)

> **WARNING (`Codex SWAP-01`, `status: "historical-archived"`):** [`deployments/maranaia-4314.json`](deployments/maranaia-4314.json) records an **archived `v0.9.1` deployment on retired genesis `0xd3ea96d20030ba39d0af8a32b6e37ed7feca0c63b565992120583c6669002aad`**. Do **NOT** consume these contract addresses on the current Maranaia Testnet (`v0.9.5` / Protocol `V18`, `genesis_hash = 0xc75bd28546165c461e1d2d49f44cfd314a4e84cbd72f27852d20c3012bd5f5c7`, `allocations_root = 0x4f415fce0b83400ea5f98136779969e00de39e0bc4a63133177c9ebaf0995dc8`) or Mainnet (`Chain 4134`).

### Archived Maranaia Testnet Deployments (`Chain 4314`, `v0.8.7`, Retired Genesis `79c5bed5...`)

| Contract | Address | Size | L2 Circuits | Fortscan |
|---|---|---:|---:|---|
| **WFORT** | `fort1wphlcpfvvdhpckmvjnpkvwgz89arma8ut3t22gp3desf6evqf8cq9rl4ap` | `32,951 B` | 1 | [View](https://fortscan.grexie.com/address/fort1wphlcpfvvdhpckmvjnpkvwgz89arma8ut3t22gp3desf6evqf8cq9rl4ap) |
| **ScopedPermitFRC20 (`pUSD`)** | `fort1y2uvv6msh8a8jn7qze5h2g76yenewvkgx9c9s5psvwndejmpgatshl0st8` | `25,350 B` | 1 | [View](https://fortscan.grexie.com/address/fort1y2uvv6msh8a8jn7qze5h2g76yenewvkgx9c9s5psvwndejmpgatshl0st8) |
| **ShieldedAssetVault** | `fort159r7deany4nzyhgqukzdq90fa5wca48g978f99pjy63a5v6gdqdq8zd86d` | `60,628 B` | 7 | [View](https://fortscan.grexie.com/address/fort159r7deany4nzyhgqukzdq90fa5wca48g978f99pjy63a5v6gdqdq8zd86d) |
| **FortSwapMathEngine** | `fort1nv7hdc8m2u4g6ap8pnpc0vssdzm0qzetlfm42j792053whdaymhst8px56` | `26,381 B` | 0 | [View](https://fortscan.grexie.com/address/fort1nv7hdc8m2u4g6ap8pnpc0vssdzm0qzetlfm42j792053whdaymhst8px56) |
| **FortSwapV2Pair (Impl)** | `fort14tg782kekzcftv22ncu6u4clhzuq5gc5erws2njhw2jekdpv0jlshp7azf` | `62,385 B` | 3 | [View](https://fortscan.grexie.com/address/fort14tg782kekzcftv22ncu6u4clhzuq5gc5erws2njhw2jekdpv0jlshp7azf) |
| **FortSwapV2Factory** | `fort1yvfkh3h2wttnfemdgw76fg89a7tsyj85rhzv6cvfuq2lz9vtp9xq0gnm7q` | `17,685 B` | 0 | [View](https://fortscan.grexie.com/address/fort1yvfkh3h2wttnfemdgw76fg89a7tsyj85rhzv6cvfuq2lz9vtp9xq0gnm7q) |
| **FortSwapV2Router** | `fort1wems4wfl5tnyawa6a952p543yuz5s03afqzex74sj2xs638gs6gsmk7xly` | `60,969 B` | 1 | [View](https://fortscan.grexie.com/address/fort1wems4wfl5tnyawa6a952p543yuz5s03afqzex74sj2xs638gs6gsmk7xly) |
| **FortSwapV3Pool (Impl)** | `fort13g72g00nc69khsr2c60wspcxje359ae4ash8dzeam7enzlkfleysg0zcw4` | `65,306 B` | 0 | [View](https://fortscan.grexie.com/address/fort13g72g00nc69khsr2c60wspcxje359ae4ash8dzeam7enzlkfleysg0zcw4) |
| **FortSwapV3Factory** | `fort15qr22dkm3n2nh34mt3tjepxamc2k7pkgnsut442gj90gvecplhhq23hp9e` | `16,983 B` | 0 | [View](https://fortscan.grexie.com/address/fort15qr22dkm3n2nh34mt3tjepxamc2k7pkgnsut442gj90gvecplhhq23hp9e) |
| **FortSwapV3ShieldedPositionManager** | `fort1z23x0lxv666txluj76jamfnet6gypqew4k2nxtj82n5utupe2d7q8t25l2` | `25,377 B` | 3 | [View](https://fortscan.grexie.com/address/fort1z23x0lxv666txluj76jamfnet6gypqew4k2nxtj82n5utupe2d7q8t25l2) |
| **FortSwapV4PoolManager (Singleton)** | `fort1m62ptp0t7y38evuzlvujdy2cha2vcqup9kdk25l6m2c0hpyuw45q0r6l4k` | `62,902 B` | 0 | [View](https://fortscan.grexie.com/address/fort1m62ptp0t7y38evuzlvujdy2cha2vcqup9kdk25l6m2c0hpyuw45q0r6l4k) |
| **ShieldedDynamicFeeHook** | `fort1ak4w6050v0hs4ag62aru869tg8zl4hs98utx4rc84s0gzdcarc8qns26gr` | `22,447 B` | 0 | [View](https://fortscan.grexie.com/address/fort1ak4w6050v0hs4ag62aru869tg8zl4hs98utx4rc84s0gzdcarc8qns26gr) |
| **FortSwapV4Router** | `fort1ywd3mhm6htlwqlfgyx4gy6w0j33jdavps5nknjypenqr7rey6uwqn84cs7` | `45,054 B` | 1 | [View](https://fortscan.grexie.com/address/fort1ywd3mhm6htlwqlfgyx4gy6w0j33jdavps5nknjypenqr7rey6uwqn84cs7) |
| **ShieldedFRC34Token (`sUSD`)** | `fort18uamkd4g6gzcmhwdqludwp4t7rgj7frtkut405qz3t5r7p8km7xs9udanj` | `42,424 B` | 7 | [View](https://fortscan.grexie.com/address/fort18uamkd4g6gzcmhwdqludwp4t7rgj7frtkut405qz3t5r7p8km7xs9udanj) |
| **TestShieldedFRC34Token (`sGOLD`)** | `fort1kus8cmn47p2y8kjcu9a50e9daxd446e6rydwj2vpkaz26jgahp5qluemd7` | `45,690 B` | 8 | [View](https://fortscan.grexie.com/address/fort1kus8cmn47p2y8kjcu9a50e9daxd446e6rydwj2vpkaz26jgahp5qluemd7) |

#### Live Reference Pools (`tFRC20` FRC-20 / `sUSD` FRC-34+Escrow)

- **V2 Cloned Pair (`FORTCLN1`):** `fort17436rc5xh9csjm8ht2swfvjp3jtds9vlj4kkr590fwasvegqeplsxgnkf4` ([Fortscan](https://fortscan.grexie.com/address/fort17436rc5xh9csjm8ht2swfvjp3jtds9vlj4kkr590fwasvegqeplsxgnkf4))
- **V3 Cloned Pool (`3000 pips` = `30 bps` / `0.30%`, `tickSpacing = 60`):** `fort1lqweaj8np3rljjnfj8w7d73mv7mtskl8pvlmdvznkhs7d52m0t0s86xgfl` ([Fortscan](https://fortscan.grexie.com/address/fort1lqweaj8np3rljjnfj8w7d73mv7mtskl8pvlmdvznkhs7d52m0t0s86xgfl))
- **V4 Singleton Pool (`DYNAMIC_FEE_FLAG` + `ShieldedDynamicFeeHook`):** `poolId = 0xa1710757ac2ddfd58c804a7f110f04bbbfed7293d87d879d93a132c8ac6135e9` ([Init Tx](https://fortscan.grexie.com/tx/ca9e4aede41b2edcb5620d816285598b926e1aa22dda487a1827d7a3ee2aa203))
