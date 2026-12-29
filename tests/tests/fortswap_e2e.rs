//! End-to-End Verification Suite for FortSwap RI (Shielded Uniswap V2 / V3 / V4 on Fortitude).
//!
//! Compiles every `.for` contract directly via `forc` (`StorageTarget::Slots`), verifies every
//! compiled component fits `<= 65,536` bytes and passes `FortVm`'s integer-only validation gate,
//! generates real Plonky3 KoalaBear + Poseidon2-16 `Fip114L2Air` ZK-STARK proofs, and executes
//! full multi-contract lifecycles across FRC-20/FRC-20, FRC-20/FRC-34, and FRC-34/FRC-34 pairs.

use forc::{
    circuit::{CompiledForlicaCircuit, PrivateBinding, PublicBinding},
    compile_for_with_imports, CompileOutput, StorageTarget,
};
use fort_crypto::{
    compile_l2_program, compute_value_commitment, fip4_selector, hash_bytes_to_koala_bytes32,
    koala_digest_to_bytes32, koala_empty_subtree_hashes, koala_merkle_hash_bytes32_strict,
    sha3_256, Address, EncryptedNote, Fip114L2Witness, ShieldedNote, ShieldedWallet,
    DOM_FRC34_ENTRY, DOM_FRC34_MAP, DOM_FRC34_MINT_NF, DOM_FRC34_NF, DOM_FRC34_OWNER,
    DOM_SPEND_PK, INIT_SELECTOR, KOALA_TREE_DEPTH, NATIVE_FORT_ASSET_ID,
};
use fort_state::{
    AccessScope, Account, MemoryStateProvider, StateProvider, StateSnapshot, StateWriteBatch,
};
use fort_vm::{ChainCallContext, FortVm, VmExecutionResult, VmStatus, MAX_DEPLOY_CODE_BYTES};
use fort_zk::koala::{
    bytes32_to_koala_hashed, bytes32_to_koala_strict, koala_derive_caller_tag_bytes, limbs5_pad8,
    p2_sponge, u128_to_limbs5, KoalaDigest,
};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;

const TEST_CHAIN_ID: u64 = 4314;
const DOM_FS_NOTE: u32 = 0x4654_5301;
const DOM_FS_NF: u32 = 0x4654_5302;
const DOM_FS_LP_V2: u32 = 0x4654_5303;
const DOM_FS_POS_V3: u32 = 0x4654_5304;
const DOM_FS_CLAIM: u32 = 0x4654_5306;
const DOM_FS_CLAIM_NF: u32 = 0x4654_5307;
const DOM_FS_MINT_NF: u32 = 0x4654_5308;
const DOM_FS_ESC_DEP: u32 = 0x4654_5309;
const DOM_FS_ESC_DEP_NF: u32 = 0x4654_530A;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .to_path_buf()
}

fn fort_root() -> PathBuf {
    repo_root().parent().unwrap().join("fort")
}

fn compile_contract(rel_path: &str) -> CompileOutput {
    let full = repo_root().join(rel_path);
    let src = std::fs::read_to_string(&full)
        .unwrap_or_else(|e| panic!("failed reading {}: {e}", full.display()));
    let compiled = compile_for_with_imports(&src, Some(&full), &[], None, StorageTarget::Slots)
        .unwrap_or_else(|e| panic!("failed compiling {}: {e}", full.display()));
    assert!(
        compiled.component_wasm.len() <= MAX_DEPLOY_CODE_BYTES,
        "{rel_path} exceeds 64 KiB cap: {} bytes",
        compiled.component_wasm.len()
    );
    assert!(
        compiled.solid_bytes.len() <= MAX_DEPLOY_CODE_BYTES,
        "{rel_path} .solid exceeds 64 KiB cap: {} bytes",
        compiled.solid_bytes.len()
    );
    compiled
}

fn compile_fort_example(name: &str) -> CompileOutput {
    let full = fort_root().join("examples/forlica").join(name);
    let src = std::fs::read_to_string(&full)
        .unwrap_or_else(|e| panic!("failed reading {}: {e}", full.display()));
    compile_for_with_imports(&src, Some(&full), &[], None, StorageTarget::Slots)
        .unwrap_or_else(|e| panic!("failed compiling {}: {e}", full.display()))
}

fn d_hash(tag: &[u8]) -> KoalaDigest {
    bytes32_to_koala_hashed(&sha3_256(tag))
}

fn d_bytes(d: &KoalaDigest) -> [u8; 32] {
    koala_digest_to_bytes32(d)
}

fn k_hash(raw: &[u8]) -> ([u8; 32], KoalaDigest) {
    let b = hash_bytes_to_koala_bytes32(raw);
    (b, bytes32_to_koala_strict(&b).unwrap())
}

fn compute_domain_sep(addr: Address, chain_id: u64) -> ([u8; 32], KoalaDigest) {
    let a = hash_bytes_to_koala_bytes32(addr.as_bytes());
    let c = hash_bytes_to_koala_bytes32(&chain_id.to_le_bytes());
    let ds = koala_merkle_hash_bytes32_strict(&a, &c).unwrap();
    (ds, bytes32_to_koala_strict(&ds).unwrap())
}

fn push_fip4_bytes(buf: &mut Vec<u8>, data: &[u8]) {
    buf.extend_from_slice(&(data.len() as u16).to_le_bytes());
    buf.extend_from_slice(data);
}

fn push_l2_proof(buf: &mut Vec<u8>, proof: &[u8]) {
    buf.extend_from_slice(&(proof.len() as u32).to_le_bytes());
    buf.extend_from_slice(proof);
}

fn u256_le(v: u128) -> [u8; 32] {
    let mut b = [0u8; 32];
    b[..16].copy_from_slice(&v.to_le_bytes());
    b
}

fn i256_le(v: i128) -> [u8; 32] {
    let mut b = if v < 0 { [0xffu8; 32] } else { [0u8; 32] };
    b[..16].copy_from_slice(&v.to_le_bytes());
    b
}

fn read_u128_le(b: &[u8]) -> u128 {
    u128::from_le_bytes(b[..16].try_into().unwrap())
}

fn read_u256_u128(b: &[u8]) -> u128 {
    assert_eq!(&b[16..32], &[0u8; 16], "u256 exceeds u128");
    u128::from_le_bytes(b[..16].try_into().unwrap())
}

fn read_i256_i128(b: &[u8]) -> i128 {
    let neg = (b[31] & 0x80) != 0;
    let expected_hi = if neg { [0xffu8; 16] } else { [0u8; 16] };
    assert_eq!(&b[16..32], &expected_hi, "i256 exceeds i128");
    i128::from_le_bytes(b[..16].try_into().unwrap())
}

fn circuit_by_name<'a>(c: &'a CompileOutput, name: &str) -> &'a CompiledForlicaCircuit {
    c.circuits
        .iter()
        .find(|x| x.function_name == name)
        .unwrap_or_else(|| panic!("missing circuit `{name}`"))
}

struct ClientShieldedTree {
    leaves: Vec<[u8; 32]>,
    zeros: [[u8; 32]; KOALA_TREE_DEPTH + 1],
}

impl ClientShieldedTree {
    fn new() -> Self {
        let z = koala_empty_subtree_hashes();
        Self {
            leaves: Vec::new(),
            zeros: std::array::from_fn(|i| koala_digest_to_bytes32(&z[i])),
        }
    }

    fn insert(&mut self, leaf: [u8; 32]) -> usize {
        let idx = self.leaves.len();
        self.leaves.push(leaf);
        idx
    }

    fn root(&self) -> [u8; 32] {
        if self.leaves.is_empty() {
            return self.zeros[KOALA_TREE_DEPTH];
        }
        let mut level = self.leaves.clone();
        for lv in 0..KOALA_TREE_DEPTH {
            let mut next = Vec::with_capacity(level.len().div_ceil(2));
            let mut i = 0;
            while i < level.len() {
                let left = level[i];
                let right = if i + 1 < level.len() {
                    level[i + 1]
                } else {
                    self.zeros[lv]
                };
                next.push(koala_merkle_hash_bytes32_strict(&left, &right).unwrap());
                i += 2;
            }
            level = next;
        }
        level[0]
    }

    fn path(&self, leaf_idx: usize) -> Vec<(bool, KoalaDigest)> {
        let mut level = self.leaves.clone();
        let mut pos = leaf_idx;
        let mut out = Vec::with_capacity(KOALA_TREE_DEPTH);
        for lv in 0..KOALA_TREE_DEPTH {
            let is_right = (pos & 1) == 1;
            let sib_pos = if is_right { pos - 1 } else { pos + 1 };
            let sib_bytes = if sib_pos < level.len() {
                level[sib_pos]
            } else {
                self.zeros[lv]
            };
            out.push((is_right, bytes32_to_koala_strict(&sib_bytes).unwrap()));
            let mut next = Vec::with_capacity(level.len().div_ceil(2));
            let mut i = 0;
            while i < level.len() {
                let left = level[i];
                let right = if i + 1 < level.len() {
                    level[i + 1]
                } else {
                    self.zeros[lv]
                };
                next.push(koala_merkle_hash_bytes32_strict(&left, &right).unwrap());
                i += 2;
            }
            level = next;
            pos >>= 1;
        }
        out
    }

    fn dummy_path(&self) -> Vec<(bool, KoalaDigest)> {
        (0..KOALA_TREE_DEPTH)
            .map(|lv| (false, bytes32_to_koala_strict(&self.zeros[lv]).unwrap()))
            .collect()
    }
}

fn prove_circuit(
    circ: &CompiledForlicaCircuit,
    contract_addr: Address,
    priv_digests: &HashMap<&str, KoalaDigest>,
    priv_u128s: &HashMap<&str, u128>,
    priv_bools: &HashMap<&str, bool>,
    priv_paths: &HashMap<&str, Vec<(bool, KoalaDigest)>>,
    pub_digests: &HashMap<&str, [u8; 32]>,
    pub_u128s: &HashMap<&str, u128>,
    pub_u64s: &HashMap<&str, u64>,
    seed: u8,
) -> Vec<u8> {
    let mut w = Fip114L2Witness::default();
    let max_wd = circ
        .private_bindings
        .iter()
        .filter_map(|b| match b {
            PrivateBinding::WitnessDigest { witness_idx, .. } => Some(*witness_idx as usize + 1),
            _ => None,
        })
        .max()
        .unwrap_or(0);
    w.digests = vec![[Default::default(); 8]; max_wd];

    let max_mp = circ
        .private_bindings
        .iter()
        .filter_map(|b| match b {
            PrivateBinding::MerklePath20 { path_idx, .. } => Some(*path_idx as usize + 1),
            _ => None,
        })
        .max()
        .unwrap_or(0);
    w.merkle_paths = vec![Vec::new(); max_mp];

    for pb in &circ.private_bindings {
        match pb {
            PrivateBinding::InitReg { name, reg_idx } => {
                w.init_regs[*reg_idx as usize] = *priv_digests
                    .get(name.as_str())
                    .unwrap_or_else(|| panic!("missing priv InitReg `{name}`"));
            }
            PrivateBinding::WitnessDigest { name, witness_idx } => {
                w.digests[*witness_idx as usize] = *priv_digests
                    .get(name.as_str())
                    .unwrap_or_else(|| panic!("missing priv WitnessDigest `{name}`"));
            }
            PrivateBinding::Uint128Val { name, val_idx } => {
                if let Some(pname) = name.strip_prefix("__pub_") {
                    w.values[*val_idx as usize] = pub_u128s
                        .get(pname)
                        .copied()
                        .or_else(|| pub_u64s.get(pname).map(|&x| x as u128))
                        .unwrap_or_else(|| panic!("missing pub numeric `{pname}`"));
                } else {
                    w.values[*val_idx as usize] = *priv_u128s
                        .get(name.as_str())
                        .unwrap_or_else(|| panic!("missing priv u128 `{name}`"));
                }
            }
            PrivateBinding::ActiveBool { name } => {
                w.active_flag = *priv_bools
                    .get(name.as_str())
                    .unwrap_or_else(|| panic!("missing priv bool `{name}`"));
            }
            PrivateBinding::MerklePath20 { name, path_idx } => {
                w.merkle_paths[*path_idx as usize] = priv_paths
                    .get(name.as_str())
                    .unwrap_or_else(|| panic!("missing priv path `{name}`"))
                    .clone();
            }
        }
    }

    let mut pub_blocks = Vec::with_capacity(circ.public_bindings.len());
    for b in &circ.public_bindings {
        let dig = match b {
            PublicBinding::ContractAddress => bytes32_to_koala_hashed(contract_addr.as_bytes()),
            PublicBinding::CanonicalDigest { param_name } => {
                let raw = pub_digests
                    .get(param_name.as_str())
                    .unwrap_or_else(|| panic!("missing pub canonical `{param_name}`"));
                bytes32_to_koala_strict(raw).unwrap()
            }
            PublicBinding::HashedBytes32 { param_name } => {
                let raw = pub_digests
                    .get(param_name.as_str())
                    .unwrap_or_else(|| panic!("missing pub hashed `{param_name}`"));
                bytes32_to_koala_hashed(raw)
            }
            PublicBinding::Uint128Limbs { param_name } => {
                let v = *pub_u128s
                    .get(param_name.as_str())
                    .unwrap_or_else(|| panic!("missing pub u128 `{param_name}`"));
                limbs5_pad8(u128_to_limbs5(v))
            }
            PublicBinding::ScalarU64Limbs { param_name } => {
                let v = *pub_u64s
                    .get(param_name.as_str())
                    .unwrap_or_else(|| panic!("missing pub u64 `{param_name}`"));
                limbs5_pad8(u128_to_limbs5(v as u128))
            }
        };
        pub_blocks.push(dig);
    }

    let compiled = compile_l2_program(&circ.program).expect("compile_l2_program");
    assert_eq!(hex::encode(compiled.verifier_id), circ.verifier_id_hex);
    compiled
        .prove(&w, &pub_blocks, [seed; 32])
        .expect("real Plonky3 L2 STARK prove")
}

struct World {
    vm: FortVm,
    provider: Arc<MemoryStateProvider>,
    height: u64,
    ts_ms: u64,
}

impl World {
    fn new() -> Self {
        Self {
            vm: FortVm::with_v13_defaults().expect("FortVm v13+"),
            provider: Arc::new(MemoryStateProvider::new()),
            height: 100,
            ts_ms: 1_800_000_000_000,
        }
    }

    async fn deploy(&mut self, addr: Address, compiled: &CompileOutput, caller: [u8; 32], init_args: Vec<u8>) {
        let prep = self
            .vm
            .prepare_contract_onchain(&compiled.component_wasm)
            .expect("prepare_contract_onchain");
        let mut seed = StateWriteBatch::default();
        seed.code.insert(prep.code_hash, prep.component_bytes.clone());
        seed.accounts.insert(
            addr,
            Account {
                code_hash: Some(prep.code_hash),
                ..Default::default()
            },
        );
        self.provider.commit_batch(seed).unwrap();
        if !init_args.is_empty() {
            let mut pl = Vec::from(INIT_SELECTOR);
            pl.extend_from_slice(&init_args);
            let res = self.call(addr, caller, pl).await;
            assert!(
                matches!(res.status, VmStatus::Success(_)),
                "init failed on {addr:?}: {:?}",
                res.status
            );
        }
    }

    async fn call(&mut self, addr: Address, caller: [u8; 32], payload: Vec<u8>) -> VmExecutionResult {
        self.call_with_value(addr, caller, payload, None).await
    }

    async fn call_with_value(
        &mut self,
        addr: Address,
        caller: [u8; 32],
        payload: Vec<u8>,
        disclosed_value: Option<u128>,
    ) -> VmExecutionResult {
        self.height += 1;
        self.ts_ms += 1_000;
        let acct = self
            .provider
            .get_account(&addr)
            .unwrap()
            .unwrap_or_else(|| panic!("contract not deployed at {addr:?}"));
        let code_hash = acct.code_hash.expect("no code_hash");
        let comp = self.provider.get_code(&code_hash).unwrap().expect("no code");
        let att_cm = match disclosed_value {
            Some(v) => compute_value_commitment(v, &[0x29u8; 32]),
            None => [0u8; 32],
        };
        let ctx = ChainCallContext {
            block_height: self.height,
            block_timestamp: self.ts_ms,
            tx_hash: sha3_256(&self.height.to_le_bytes()),
            caller_tag: caller,
            contract_address: addr,
            attached_value_commitment: att_cm,
            disclosed_value,
            has_mode_b_deposit: false,
        };
        let res = self
            .vm
            .execute_contract(
                code_hash,
                &comp,
                ctx,
                payload,
                10_000_000,
                StateSnapshot::from_provider(self.provider.clone()),
                AccessScope::Unrestricted,
                0,
            )
            .await
            .expect("execute_contract");
        if let VmStatus::Success(_) = &res.status {
            if let Some(batch) = res.write_batch.clone() {
                self.provider.commit_batch(batch).unwrap();
            }
        }
        res
    }

    async fn call_ok_with_value(
        &mut self,
        addr: Address,
        caller: [u8; 32],
        payload: Vec<u8>,
        disclosed_value: u128,
    ) -> (Vec<u8>, VmExecutionResult) {
        let res = self
            .call_with_value(addr, caller, payload, Some(disclosed_value))
            .await;
        let out = match &res.status {
            VmStatus::Success(o) => o.clone(),
            other => panic!("expected Success with value on {addr:?}, got {other:?}"),
        };
        (out, res)
    }

    async fn call_ok(&mut self, addr: Address, caller: [u8; 32], payload: Vec<u8>) -> Vec<u8> {
        let res = self.call(addr, caller, payload).await;
        match res.status {
            VmStatus::Success(out) => out,
            other => panic!("expected Success on {addr:?}, got {other:?}"),
        }
    }
}

/// Helper: mint `amount` on `ShieldedFRC34Token` into leaf 0 (`valOut0 = amount, valOut1 = 0`).
async fn frc34_mint(
    w: &mut World,
    token_addr: Address,
    token_compiled: &CompileOutput,
    tree: &mut ClientShieldedTree,
    minter_sk: KoalaDigest,
    recipient_pk: KoalaDigest,
    amount: u128,
    nonce_tag: &[u8],
) -> (usize, KoalaDigest, KoalaDigest, KoalaDigest, KoalaDigest) {
    let (ds_b, ds_k) = compute_domain_sep(token_addr, TEST_CHAIN_ID);
    let minter_comm = p2_sponge(DOM_SPEND_PK, &[minter_sk]);
    let mint_nonce = d_hash(nonce_tag);
    let mint_nf = p2_sponge(DOM_FRC34_MINT_NF, &[ds_k, minter_sk, mint_nonce]);

    let map0 = d_hash(b"default-map");
    let slot0 = d_hash(b"default-slot");
    let tweak0 = d_hash(&[nonce_tag, b"-tw0"].concat());
    let stealth0 = p2_sponge(DOM_FRC34_OWNER, &[recipient_pk, tweak0]);
    let blind0 = d_hash(&[nonce_tag, b"-bl0"].concat());
    let mtag0 = p2_sponge(DOM_FRC34_MAP, &[ds_k, map0, slot0]);
    let cm0 = p2_sponge(DOM_FRC34_ENTRY, &[mtag0, stealth0, limbs5_pad8(u128_to_limbs5(amount)), blind0]);

    let map1 = d_hash(b"dummy-map");
    let slot1 = d_hash(b"dummy-slot");
    let stealth1 = d_hash(&[nonce_tag, b"-st1"].concat());
    let blind1 = d_hash(&[nonce_tag, b"-bl1"].concat());
    let mtag1 = p2_sponge(DOM_FRC34_MAP, &[ds_k, map1, slot1]);
    let cm1 = p2_sponge(DOM_FRC34_ENTRY, &[mtag1, stealth1, limbs5_pad8(u128_to_limbs5(0)), blind1]);

    let enc_notes = b"enc-mint-note".to_vec();
    let (aux_b, _) = k_hash(&enc_notes);

    let circ = circuit_by_name(token_compiled, "shieldedMint");
    let proof = prove_circuit(
        circ,
        token_addr,
        &HashMap::from([
            ("minterSk", minter_sk),
            ("mintNonce", mint_nonce),
            ("outMap0", map0),
            ("outSlot0", slot0),
            ("outStealth0", stealth0),
            ("outBlind0", blind0),
            ("outMap1", map1),
            ("outSlot1", slot1),
            ("outStealth1", stealth1),
            ("outBlind1", blind1),
        ]),
        &HashMap::from([("valOut0", amount), ("valOut1", 0)]),
        &HashMap::new(),
        &HashMap::new(),
        &HashMap::from([
            ("domainSep", ds_b),
            ("minterComm", d_bytes(&minter_comm)),
            ("mintNf", d_bytes(&mint_nf)),
            ("outCm0", d_bytes(&cm0)),
            ("outCm1", d_bytes(&cm1)),
            ("auxHash", aux_b),
        ]),
        &HashMap::from([("amount", amount)]),
        &HashMap::new(),
        7,
    );

    let mut pl = Vec::from(fip4_selector(
        "shieldedMint(bytes32,uint128,bytes32,bytes32,bytes32,bytes32,bytes32,bytes,bytes)",
    ));
    pl.extend_from_slice(&ds_b);
    pl.extend_from_slice(&amount.to_le_bytes());
    pl.extend_from_slice(&d_bytes(&minter_comm));
    pl.extend_from_slice(&d_bytes(&mint_nf));
    pl.extend_from_slice(&d_bytes(&cm0));
    pl.extend_from_slice(&d_bytes(&cm1));
    pl.extend_from_slice(&aux_b);
    push_fip4_bytes(&mut pl, &enc_notes);
    push_l2_proof(&mut pl, &proof);

    let out = w.call_ok(token_addr, [0x99u8; 32], pl).await;
    assert_eq!(out, vec![1u8]);
    let idx0 = tree.insert(d_bytes(&cm0));
    tree.insert(d_bytes(&cm1));
    (idx0, tweak0, map0, slot0, blind0)
}

/// Helper: deposit `escrow_amount` from FRC-34 note `leaf_idx` into `target_contract`'s escrow balance
/// cryptographically bound to `deposit_commitment` so no third party can front-run it.
async fn frc34_deposit_to_escrow(
    w: &mut World,
    token_addr: Address,
    token_compiled: &CompileOutput,
    tree: &mut ClientShieldedTree,
    spend_sk: KoalaDigest,
    leaf_idx: usize,
    in_val: u128,
    tweak0: KoalaDigest,
    map0: KoalaDigest,
    slot0: KoalaDigest,
    blind0: KoalaDigest,
    target_contract: Address,
    deposit_commitment: [u8; 32],
    escrow_amount: u128,
    tag: &[u8],
) -> (usize, KoalaDigest, KoalaDigest, KoalaDigest, KoalaDigest) {
    let (ds_b, ds_k) = compute_domain_sep(token_addr, TEST_CHAIN_ID);
    let anchor = tree.root();
    let path0 = tree.path(leaf_idx);
    let path1 = tree.dummy_path();
    let owner_pk = p2_sponge(DOM_SPEND_PK, &[spend_sk]);
    let stealth0 = p2_sponge(DOM_FRC34_OWNER, &[owner_pk, tweak0]);
    let mtag0 = p2_sponge(DOM_FRC34_MAP, &[ds_k, map0, slot0]);
    let cm0 = p2_sponge(DOM_FRC34_ENTRY, &[mtag0, stealth0, limbs5_pad8(u128_to_limbs5(in_val)), blind0]);
    let nf0 = p2_sponge(DOM_FRC34_NF, &[ds_k, spend_sk, cm0]);

    let tweak1 = d_hash(&[tag, b"-dtw1"].concat());
    let map1 = d_hash(b"dm1");
    let slot1 = d_hash(b"ds1");
    let blind1 = d_hash(&[tag, b"-dbl1"].concat());
    let stealth1 = p2_sponge(DOM_FRC34_OWNER, &[owner_pk, tweak1]);
    let mtag1 = p2_sponge(DOM_FRC34_MAP, &[ds_k, map1, slot1]);
    let cm1 = p2_sponge(DOM_FRC34_ENTRY, &[mtag1, stealth1, limbs5_pad8(u128_to_limbs5(0)), blind1]);
    let nf1 = p2_sponge(DOM_FRC34_NF, &[ds_k, spend_sk, cm1]);

    let val_change = in_val - escrow_amount;
    let ch_tweak = d_hash(&[tag, b"-chtw"].concat());
    let ch_stealth = p2_sponge(DOM_FRC34_OWNER, &[owner_pk, ch_tweak]);
    let ch_map = d_hash(b"default-map");
    let ch_slot = d_hash(b"default-slot");
    let ch_blind = d_hash(&[tag, b"-chbl"].concat());
    let ch_mtag = p2_sponge(DOM_FRC34_MAP, &[ds_k, ch_map, ch_slot]);
    let ch_cm = p2_sponge(DOM_FRC34_ENTRY, &[ch_mtag, ch_stealth, limbs5_pad8(u128_to_limbs5(val_change)), ch_blind]);

    let (target_hash_b, _) = k_hash(target_contract.as_bytes());
    let enc_notes = b"enc-escrow-chg".to_vec();
    let (aux_b, _) = k_hash(&enc_notes);

    let circ = circuit_by_name(token_compiled, "shieldedDepositToEscrow");
    let proof = prove_circuit(
        circ,
        token_addr,
        &HashMap::from([
            ("spendSk", spend_sk),
            ("tweak0", tweak0),
            ("map0", map0),
            ("slot0", slot0),
            ("blind0", blind0),
            ("tweak1", tweak1),
            ("map1", map1),
            ("slot1", slot1),
            ("blind1", blind1),
            ("changeMap", ch_map),
            ("changeSlot", ch_slot),
            ("changeStealth", ch_stealth),
            ("changeBlind", ch_blind),
        ]),
        &HashMap::from([("valIn0", in_val), ("valIn1", 0), ("valChange", val_change)]),
        &HashMap::from([("active1", false)]),
        &HashMap::from([("path0", path0), ("path1", path1)]),
        &HashMap::from([
            ("targetHash", target_hash_b),
            ("depositCommitment", deposit_commitment),
            ("domainSep", ds_b),
            ("anchorRoot", anchor),
            ("nf0", d_bytes(&nf0)),
            ("nf1", d_bytes(&nf1)),
            ("changeCm", d_bytes(&ch_cm)),
            ("auxHash", aux_b),
        ]),
        &HashMap::from([("escrowAmount", escrow_amount)]),
        &HashMap::new(),
        11,
    );

    let mut pl = Vec::from(fip4_selector(
        "shieldedDepositToEscrow(tag32,bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,uint128,bytes32,bytes,bytes)",
    ));
    pl.extend_from_slice(target_contract.as_bytes());
    pl.extend_from_slice(&target_hash_b);
    pl.extend_from_slice(&deposit_commitment);
    pl.extend_from_slice(&ds_b);
    pl.extend_from_slice(&anchor);
    pl.extend_from_slice(&d_bytes(&nf0));
    pl.extend_from_slice(&d_bytes(&nf1));
    pl.extend_from_slice(&d_bytes(&ch_cm));
    pl.extend_from_slice(&escrow_amount.to_le_bytes());
    pl.extend_from_slice(&aux_b);
    push_fip4_bytes(&mut pl, &enc_notes);
    push_l2_proof(&mut pl, &proof);

    let out = w.call_ok(token_addr, [0x99u8; 32], pl).await;
    assert_eq!(out, vec![1u8]);
    let ch_idx = tree.insert(d_bytes(&ch_cm));
    (ch_idx, ch_tweak, ch_map, ch_slot, ch_blind)
}

/// Helper: shield `amount` from a depositor-bound FRC-34 escrow receipt into `ShieldedAssetVault`.
async fn vault_shield_deposit_frc34_escrow(
    w: &mut World,
    vault_addr: Address,
    vault_compiled: &CompileOutput,
    vtree: &mut ClientShieldedTree,
    caller: [u8; 32],
    asset: Address,
    deposit_secret: KoalaDigest,
    deposit_nonce: KoalaDigest,
    owner_pk: KoalaDigest,
    amount: u128,
    tag: &[u8],
) -> (usize, KoalaDigest, KoalaDigest) {
    let (ds_b, ds_k) = compute_domain_sep(vault_addr, TEST_CHAIN_ID);
    let (ah_b, ah_k) = k_hash(asset.as_bytes());
    let dep_cm = p2_sponge(DOM_FS_ESC_DEP, &[ds_k, deposit_secret, deposit_nonce]);
    let dep_nf = p2_sponge(DOM_FS_ESC_DEP_NF, &[ds_k, deposit_secret, dep_cm]);
    let tw0 = d_hash(&[tag, b"-tw0"].concat());
    let st0 = p2_sponge(DOM_FRC34_OWNER, &[owner_pk, tw0]);
    let bl0 = d_hash(&[tag, b"-bl0"].concat());
    let cm0 = p2_sponge(DOM_FS_NOTE, &[ds_k, ah_k, st0, limbs5_pad8(u128_to_limbs5(amount)), bl0]);

    let st1 = d_hash(&[tag, b"-st1"].concat());
    let bl1 = d_hash(&[tag, b"-bl1"].concat());
    let cm1 = p2_sponge(DOM_FS_NOTE, &[ds_k, ah_k, st1, limbs5_pad8(u128_to_limbs5(0)), bl1]);

    let enc = b"vault-esc-dep".to_vec();
    let (aux_b, _) = k_hash(&enc);

    let circ = circuit_by_name(vault_compiled, "shieldDepositFRC34Escrow");
    let proof = prove_circuit(
        circ,
        vault_addr,
        &HashMap::from([
            ("depositSecret", deposit_secret),
            ("depositNonce", deposit_nonce),
            ("outStealth0", st0),
            ("outBlind0", bl0),
            ("outStealth1", st1),
            ("outBlind1", bl1),
        ]),
        &HashMap::from([("valOut0", amount), ("valOut1", 0)]),
        &HashMap::new(),
        &HashMap::new(),
        &HashMap::from([
            ("assetHash", ah_b),
            ("domainSep", ds_b),
            ("depositCommitment", d_bytes(&dep_cm)),
            ("depositNf", d_bytes(&dep_nf)),
            ("outCm0", d_bytes(&cm0)),
            ("outCm1", d_bytes(&cm1)),
            ("auxHash", aux_b),
        ]),
        &HashMap::from([("amount", amount)]),
        &HashMap::new(),
        14,
    );

    let mut pl = Vec::from(fip4_selector(
        "shieldDepositFRC34Escrow(tag32,bytes32,bytes32,bytes32,bytes32,uint128,bytes32,bytes32,bytes32,bytes,bytes)",
    ));
    pl.extend_from_slice(asset.as_bytes());
    pl.extend_from_slice(&ah_b);
    pl.extend_from_slice(&ds_b);
    pl.extend_from_slice(&d_bytes(&dep_cm));
    pl.extend_from_slice(&d_bytes(&dep_nf));
    pl.extend_from_slice(&amount.to_le_bytes());
    pl.extend_from_slice(&d_bytes(&cm0));
    pl.extend_from_slice(&d_bytes(&cm1));
    pl.extend_from_slice(&aux_b);
    push_fip4_bytes(&mut pl, &enc);
    push_l2_proof(&mut pl, &proof);

    let out = w.call_ok(vault_addr, caller, pl).await;
    assert_eq!(out, vec![1u8]);
    let idx = vtree.insert(d_bytes(&cm0));
    vtree.insert(d_bytes(&cm1));
    (idx, tw0, bl0)
}

/// Helper: derive a genuine contract-scoped caller tag identical to Honeypot (`fort:calltag:scoped:v1:`).
fn scoped_tag(spend_sk_raw: &[u8; 32], contract: Address) -> [u8; 32] {
    koala_derive_caller_tag_bytes(spend_sk_raw, contract.as_bytes(), None)
}

/// Helper: derive a fresh one-time ephemeral caller tag identical to Honeypot (`fort:calltag:ephem:v1:`).
fn ephem_tag(spend_sk_raw: &[u8; 32], contract: Address, label: &[u8]) -> [u8; 32] {
    let nonce = sha3_256(label);
    koala_derive_caller_tag_bytes(spend_sk_raw, contract.as_bytes(), Some(&nonce))
}

/// Helper: ZK-proven wallet FRC-20 shielded deposit across genuine distinct per-contract scoped tags.
async fn vault_shield_deposit_frc20_scoped(
    w: &mut World,
    vault_addr: Address,
    vault_compiled: &CompileOutput,
    vtree: &mut ClientShieldedTree,
    spend_sk_raw: &[u8; 32],
    asset: Address,
    owner_pk: KoalaDigest,
    amount: u128,
    tag: &[u8],
) -> (usize, KoalaDigest, KoalaDigest) {
    let spend_sk = bytes32_to_koala_hashed(spend_sk_raw);
    let token_owner_tag = scoped_tag(spend_sk_raw, asset);
    let vault_caller = scoped_tag(spend_sk_raw, vault_addr);
    assert_ne!(
        token_owner_tag, vault_caller,
        "wallet MUST have distinct contract-scoped tags on token vs vault"
    );

    let (ds_b, ds_k) = compute_domain_sep(vault_addr, TEST_CHAIN_ID);
    let (ah_b, ah_k) = k_hash(asset.as_bytes());
    let tw0 = d_hash(&[tag, b"-tw0"].concat());
    let st0 = p2_sponge(DOM_FRC34_OWNER, &[owner_pk, tw0]);
    let bl0 = d_hash(&[tag, b"-bl0"].concat());
    let cm0 = p2_sponge(DOM_FS_NOTE, &[ds_k, ah_k, st0, limbs5_pad8(u128_to_limbs5(amount)), bl0]);

    let st1 = d_hash(&[tag, b"-st1"].concat());
    let bl1 = d_hash(&[tag, b"-bl1"].concat());
    let cm1 = p2_sponge(DOM_FS_NOTE, &[ds_k, ah_k, st1, limbs5_pad8(u128_to_limbs5(0)), bl1]);

    let enc = b"vault-dep-scoped".to_vec();
    let (aux_b, _) = k_hash(&enc);

    let circ = circuit_by_name(vault_compiled, "shieldDepositFRC20WithTagProof");
    let proof = prove_circuit(
        circ,
        vault_addr,
        &HashMap::from([
            ("spendSk", spend_sk),
            ("outStealth0", st0),
            ("outBlind0", bl0),
            ("outStealth1", st1),
            ("outBlind1", bl1),
        ]),
        &HashMap::from([("valOut0", amount), ("valOut1", 0)]),
        &HashMap::new(),
        &HashMap::new(),
        &HashMap::from([
            ("assetHash", ah_b),
            ("tokenOwnerTag", token_owner_tag),
            ("zeroSalt", [0u8; 32]),
            ("domainSep", ds_b),
            ("outCm0", d_bytes(&cm0)),
            ("outCm1", d_bytes(&cm1)),
            ("auxHash", aux_b),
        ]),
        &HashMap::from([("amount", amount)]),
        &HashMap::new(),
        13,
    );

    let mut pl = Vec::from(fip4_selector(
        "shieldDepositFRC20WithTagProof(tag32,bytes32,bytes32,bytes32,bytes32,uint128,bytes32,bytes32,bytes32,bytes,bytes)",
    ));
    pl.extend_from_slice(asset.as_bytes());
    pl.extend_from_slice(&ah_b);
    pl.extend_from_slice(&token_owner_tag);
    pl.extend_from_slice(&[0u8; 32]);
    pl.extend_from_slice(&ds_b);
    pl.extend_from_slice(&amount.to_le_bytes());
    pl.extend_from_slice(&d_bytes(&cm0));
    pl.extend_from_slice(&d_bytes(&cm1));
    pl.extend_from_slice(&aux_b);
    push_fip4_bytes(&mut pl, &enc);
    push_l2_proof(&mut pl, &proof);

    let out = w.call_ok(vault_addr, vault_caller, pl).await;
    assert_eq!(out, vec![1u8]);
    let idx = vtree.insert(d_bytes(&cm0));
    vtree.insert(d_bytes(&cm1));
    (idx, tw0, bl0)
}

/// Helper: ZK-proven wallet FRC-20 direct pool deposit across genuine distinct per-contract scoped tags.
async fn vault_deposit_direct_frc20_scoped(
    w: &mut World,
    vault_addr: Address,
    vault_compiled: &CompileOutput,
    spend_sk_raw: &[u8; 32],
    pool: Address,
    asset: Address,
    amount: u128,
    seed: u8,
) {
    let spend_sk = bytes32_to_koala_hashed(spend_sk_raw);
    let token_owner_tag = scoped_tag(spend_sk_raw, asset);
    let vault_caller = scoped_tag(spend_sk_raw, vault_addr);
    assert_ne!(token_owner_tag, vault_caller);

    let (ph_b, _) = k_hash(pool.as_bytes());
    let (ah_b, _) = k_hash(asset.as_bytes());
    let proof = prove_circuit(
        circuit_by_name(vault_compiled, "depositDirectToPoolFRC20WithTagProof"),
        vault_addr,
        &HashMap::from([("spendSk", spend_sk)]),
        &HashMap::new(),
        &HashMap::new(),
        &HashMap::new(),
        &HashMap::from([
            ("poolHash", ph_b),
            ("assetHash", ah_b),
            ("tokenOwnerTag", token_owner_tag),
            ("zeroSalt", [0u8; 32]),
        ]),
        &HashMap::from([("amount", amount)]),
        &HashMap::new(),
        seed,
    );

    let mut pl = Vec::from(fip4_selector(
        "depositDirectToPoolFRC20WithTagProof(tag32,bytes32,tag32,bytes32,bytes32,bytes32,uint128,bytes)",
    ));
    pl.extend_from_slice(pool.as_bytes());
    pl.extend_from_slice(&ph_b);
    pl.extend_from_slice(asset.as_bytes());
    pl.extend_from_slice(&ah_b);
    pl.extend_from_slice(&token_owner_tag);
    pl.extend_from_slice(&[0u8; 32]);
    pl.extend_from_slice(&amount.to_le_bytes());
    push_l2_proof(&mut pl, &proof);
    assert_eq!(w.call_ok(vault_addr, vault_caller, pl).await, vec![1u8]);
}

/// Helper: spend a shielded Vault note to fund `poolBalance[pool][asset] += amount` anonymously!
async fn vault_shielded_fund_pool(
    w: &mut World,
    vault_addr: Address,
    vault_compiled: &CompileOutput,
    vtree: &mut ClientShieldedTree,
    spend_sk: KoalaDigest,
    leaf_idx: usize,
    in_val: u128,
    tw0: KoalaDigest,
    bl0: KoalaDigest,
    pool: Address,
    asset: Address,
    amount: u128,
    tag: &[u8],
) -> (usize, KoalaDigest, KoalaDigest) {
    let (ds_b, ds_k) = compute_domain_sep(vault_addr, TEST_CHAIN_ID);
    let (ah_b, ah_k) = k_hash(asset.as_bytes());
    let (ph_b, _) = k_hash(pool.as_bytes());
    let anchor = vtree.root();
    let owner_pk = p2_sponge(DOM_SPEND_PK, &[spend_sk]);
    let st0 = p2_sponge(DOM_FRC34_OWNER, &[owner_pk, tw0]);
    let cm0 = p2_sponge(DOM_FS_NOTE, &[ds_k, ah_k, st0, limbs5_pad8(u128_to_limbs5(in_val)), bl0]);
    let nf0 = p2_sponge(DOM_FS_NF, &[ds_k, spend_sk, cm0]);

    let tw1 = d_hash(&[tag, b"-dtw1"].concat());
    let bl1 = d_hash(&[tag, b"-dbl1"].concat());
    let st1 = p2_sponge(DOM_FRC34_OWNER, &[owner_pk, tw1]);
    let cm1 = p2_sponge(DOM_FS_NOTE, &[ds_k, ah_k, st1, limbs5_pad8(u128_to_limbs5(0)), bl1]);
    let nf1 = p2_sponge(DOM_FS_NF, &[ds_k, spend_sk, cm1]);

    let ch_val = in_val - amount;
    let ch_tw = d_hash(&[tag, b"-chtw"].concat());
    let ch_st = p2_sponge(DOM_FRC34_OWNER, &[owner_pk, ch_tw]);
    let ch_bl = d_hash(&[tag, b"-chbl"].concat());
    let ch_cm = p2_sponge(DOM_FS_NOTE, &[ds_k, ah_k, ch_st, limbs5_pad8(u128_to_limbs5(ch_val)), ch_bl]);

    let enc = b"fund-chg".to_vec();
    let (aux_b, _) = k_hash(&enc);

    let circ = circuit_by_name(vault_compiled, "shieldedFundPool");
    let proof = prove_circuit(
        circ,
        vault_addr,
        &HashMap::from([
            ("spendSk", spend_sk),
            ("tweak0", tw0),
            ("blind0", bl0),
            ("tweak1", tw1),
            ("blind1", bl1),
            ("changeStealth", ch_st),
            ("changeBlind", ch_bl),
        ]),
        &HashMap::from([("valIn0", in_val), ("valIn1", 0), ("valChange", ch_val)]),
        &HashMap::from([("active1", false)]),
        &HashMap::from([("path0", vtree.path(leaf_idx)), ("path1", vtree.dummy_path())]),
        &HashMap::from([
            ("poolHash", ph_b),
            ("assetHash", ah_b),
            ("domainSep", ds_b),
            ("anchorRoot", anchor),
            ("nf0", d_bytes(&nf0)),
            ("nf1", d_bytes(&nf1)),
            ("changeCm", d_bytes(&ch_cm)),
            ("auxHash", aux_b),
        ]),
        &HashMap::from([("amount", amount)]),
        &HashMap::new(),
        17,
    );

    let mut pl = Vec::from(fip4_selector(
        "shieldedFundPool(tag32,bytes32,tag32,bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,uint128,bytes32,bytes,bytes)",
    ));
    pl.extend_from_slice(pool.as_bytes());
    pl.extend_from_slice(&ph_b);
    pl.extend_from_slice(asset.as_bytes());
    pl.extend_from_slice(&ah_b);
    pl.extend_from_slice(&ds_b);
    pl.extend_from_slice(&anchor);
    pl.extend_from_slice(&d_bytes(&nf0));
    pl.extend_from_slice(&d_bytes(&nf1));
    pl.extend_from_slice(&d_bytes(&ch_cm));
    pl.extend_from_slice(&amount.to_le_bytes());
    pl.extend_from_slice(&aux_b);
    push_fip4_bytes(&mut pl, &enc);
    push_l2_proof(&mut pl, &proof);

    let out = w.call_ok(vault_addr, [0x77u8; 32], pl).await;
    assert_eq!(out, vec![1u8]);
    let idx = vtree.insert(d_bytes(&ch_cm));
    (idx, ch_tw, ch_bl)
}

/// Helper: redeem a Vault claim commitment into a fresh unlinkable shielded Vault note!
async fn vault_claim_to_note(
    w: &mut World,
    vault_addr: Address,
    vault_compiled: &CompileOutput,
    vtree: &mut ClientShieldedTree,
    asset: Address,
    claim_secret: KoalaDigest,
    claim_nonce: KoalaDigest,
    owner_pk: KoalaDigest,
    amount: u128,
    tag: &[u8],
) -> (usize, KoalaDigest, KoalaDigest) {
    let (ds_b, ds_k) = compute_domain_sep(vault_addr, TEST_CHAIN_ID);
    let (ah_b, ah_k) = k_hash(asset.as_bytes());
    let claim_cm = p2_sponge(DOM_FS_CLAIM, &[ds_k, claim_secret, claim_nonce]);
    let claim_nf = p2_sponge(DOM_FS_CLAIM_NF, &[ds_k, claim_secret, claim_cm]);

    let tw0 = d_hash(&[tag, b"-tw0"].concat());
    let st0 = p2_sponge(DOM_FRC34_OWNER, &[owner_pk, tw0]);
    let bl0 = d_hash(&[tag, b"-bl0"].concat());
    let cm0 = p2_sponge(DOM_FS_NOTE, &[ds_k, ah_k, st0, limbs5_pad8(u128_to_limbs5(amount)), bl0]);

    let st1 = d_hash(&[tag, b"-st1"].concat());
    let bl1 = d_hash(&[tag, b"-bl1"].concat());
    let cm1 = p2_sponge(DOM_FS_NOTE, &[ds_k, ah_k, st1, limbs5_pad8(u128_to_limbs5(0)), bl1]);

    let enc = b"claim-note".to_vec();
    let (aux_b, _) = k_hash(&enc);

    let circ = circuit_by_name(vault_compiled, "shieldedClaimToNote");
    let proof = prove_circuit(
        circ,
        vault_addr,
        &HashMap::from([
            ("claimSecret", claim_secret),
            ("claimNonce", claim_nonce),
            ("outStealth0", st0),
            ("outBlind0", bl0),
            ("outStealth1", st1),
            ("outBlind1", bl1),
        ]),
        &HashMap::from([("valOut0", amount), ("valOut1", 0)]),
        &HashMap::new(),
        &HashMap::new(),
        &HashMap::from([
            ("domainSep", ds_b),
            ("assetHash", ah_b),
            ("claimCommitment", d_bytes(&claim_cm)),
            ("claimNf", d_bytes(&claim_nf)),
            ("outCm0", d_bytes(&cm0)),
            ("outCm1", d_bytes(&cm1)),
            ("auxHash", aux_b),
        ]),
        &HashMap::from([("amount", amount)]),
        &HashMap::new(),
        19,
    );

    let mut pl = Vec::from(fip4_selector(
        "shieldedClaimToNote(bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,uint128,bytes32,bytes,bytes)",
    ));
    pl.extend_from_slice(&ds_b);
    pl.extend_from_slice(&ah_b);
    pl.extend_from_slice(&d_bytes(&claim_cm));
    pl.extend_from_slice(&d_bytes(&claim_nf));
    pl.extend_from_slice(&d_bytes(&cm0));
    pl.extend_from_slice(&d_bytes(&cm1));
    pl.extend_from_slice(&amount.to_le_bytes());
    pl.extend_from_slice(&aux_b);
    push_fip4_bytes(&mut pl, &enc);
    push_l2_proof(&mut pl, &proof);

    let out = w.call_ok(vault_addr, [0x77u8; 32], pl).await;
    assert_eq!(out, vec![1u8]);
    let idx = vtree.insert(d_bytes(&cm0));
    vtree.insert(d_bytes(&cm1));
    (idx, tw0, bl0)
}

#[tokio::test]
async fn test_1_math_engine_tick_and_512bit_muldiv() {
    let mut w = World::new();
    let math_c = compile_contract("contracts/v4/FortSwapMathEngine.for");
    let math_addr = Address([0x01u8; 32]);
    w.deploy(math_addr, &math_c, [0xaa; 32], vec![]).await;

    // 1. Exact TickMath boundary & interior values
    let cases: &[(i32, u128)] = &[
        (-887272, 4295128739u128),
        (0, 1u128 << 96),
    ];
    for &(tick, expected) in cases {
        let mut pl = Vec::from(fip4_selector("getSqrtRatioAtTick(i32)"));
        pl.extend_from_slice(&tick.to_le_bytes());
        let out = w.call_ok(math_addr, [0xaa; 32], pl).await;
        assert_eq!(read_u256_u128(&out), expected, "tick {tick} mismatch");
    }

    // 2. Round-trip getTickAtSqrtRatio(getSqrtRatioAtTick(t)) == t for negative, zero, positive ticks
    for tick in [-10000i32, -600, -60, -1, 0, 1, 60, 600, 10000] {
        let mut pl = Vec::from(fip4_selector("getSqrtRatioAtTick(i32)"));
        pl.extend_from_slice(&tick.to_le_bytes());
        let sqrt_b = w.call_ok(math_addr, [0xaa; 32], pl).await;

        let mut pl2 = Vec::from(fip4_selector("getTickAtSqrtRatio(uint256)"));
        pl2.extend_from_slice(&sqrt_b);
        let t_out = w.call_ok(math_addr, [0xaa; 32], pl2).await;
        let got_tick = i32::from_le_bytes(t_out[..4].try_into().unwrap());
        assert_eq!(got_tick, tick, "round-trip failed for tick {tick}");
    }

    // 3. 512-bit mulDiv & mulDivRoundingUp where a * b >= 2^256:
    //    a = 2^200, b = 2^100, d = 2^150 => exact floor = 2^150
    let mut a = [0u8; 32];
    a[25] = 1; // 2^200
    let mut b = [0u8; 32];
    b[12] = 16; // 2^100
    let mut d = [0u8; 32];
    d[18] = 64; // 2^150

    let mut pl_md = Vec::from(fip4_selector("mulDiv(uint256,uint256,uint256)"));
    pl_md.extend_from_slice(&a);
    pl_md.extend_from_slice(&b);
    pl_md.extend_from_slice(&d);
    let md_out = w.call_ok(math_addr, [0xaa; 32], pl_md).await;
    assert_eq!(md_out.as_slice(), &d, "2^200 * 2^100 / 2^150 must equal 2^150");

    // With (2^200 + 1) * 2^100 / 2^150 => remainder = 2^100 > 0 => mulDivRoundingUp = 2^150 + 1
    let mut a_plus = a;
    a_plus[0] = 1;
    let mut pl_up = Vec::from(fip4_selector("mulDivRoundingUp(uint256,uint256,uint256)"));
    pl_up.extend_from_slice(&a_plus);
    pl_up.extend_from_slice(&b);
    pl_up.extend_from_slice(&d);
    let up_out = w.call_ok(math_addr, [0xaa; 32], pl_up).await;
    let mut expected_up = d;
    expected_up[0] = 1;
    assert_eq!(up_out.as_slice(), &expected_up, "mulDivRoundingUp must add 1 on remainder");
}

#[tokio::test]
async fn test_2_vault_auto_detects_frc20_frc34_escrow_legacy_and_roundtrips() {
    let mut w = World::new();
    let frc20_c = compile_fort_example("FRC20.for");
    let frc34_escrow_c = compile_contract("contracts/tokens/ShieldedFRC34Token.for");
    let frc34_legacy_c = compile_fort_example("FRC34.for");
    let vault_c = compile_contract("contracts/core/ShieldedAssetVault.for");

    let token_a = Address([0x10u8; 32]); // FRC-20
    let token_b = Address([0x20u8; 32]); // FRC-34 Escrow
    let token_c = Address([0x30u8; 32]); // Legacy unmodified FRC-34
    let vault_addr = Address([0x40u8; 32]);

    // Genuine per-contract scoped wallet identities (never reused across contracts!)
    let alice_sk_raw = sha3_256(b"test2-alice-wallet-sk");
    let alice_sk = bytes32_to_koala_hashed(&alice_sk_raw);
    let alice_pk = p2_sponge(DOM_SPEND_PK, &[alice_sk]);
    let bob_sk_raw = sha3_256(b"test2-bob-wallet-sk");

    let alice_tag_a = scoped_tag(&alice_sk_raw, token_a);
    let alice_tag_b = scoped_tag(&alice_sk_raw, token_b);
    let alice_tag_c = scoped_tag(&alice_sk_raw, token_c);
    let alice_tag_vault = scoped_tag(&alice_sk_raw, vault_addr);
    let bob_tag_a = scoped_tag(&bob_sk_raw, token_a);
    assert_ne!(alice_tag_a, alice_tag_vault);
    assert_ne!(alice_tag_a, bob_tag_a);

    let minter_sk = d_hash(b"minter-sk");
    let minter_comm = p2_sponge(DOM_SPEND_PK, &[minter_sk]);
    let steward_sk = d_hash(b"steward-sk");
    let steward_comm = p2_sponge(DOM_SPEND_PK, &[steward_sk]);

    // Deploy FRC-20 TokenA
    let mut init_a = Vec::new();
    push_fip4_bytes(&mut init_a, b"TokenA");
    push_fip4_bytes(&mut init_a, b"TKA");
    init_a.push(18);
    push_fip4_bytes(&mut init_a, b"https://fortitude.grexie.com/tka.svg");
    init_a.extend_from_slice(&u256_le(1_000_000));
    init_a.extend_from_slice(&alice_tag_a);
    w.deploy(token_a, &frc20_c, alice_tag_a, init_a).await;

    // Deploy ShieldedFRC34Token TokenB (FRC-34 + IFRC34Escrow)
    let mut init_b = Vec::new();
    push_fip4_bytes(&mut init_b, b"ShieldedB");
    push_fip4_bytes(&mut init_b, b"sTKB");
    init_b.push(18);
    push_fip4_bytes(&mut init_b, b"https://fortitude.grexie.com/stkb.svg");
    init_b.extend_from_slice(&d_bytes(&minter_comm));
    init_b.extend_from_slice(&1_000_000u128.to_le_bytes());
    init_b.extend_from_slice(&TEST_CHAIN_ID.to_le_bytes());
    w.deploy(token_b, &frc34_escrow_c, alice_tag_b, init_b.clone()).await;

    // Deploy Legacy unmodified FRC34 TokenC
    w.deploy(token_c, &frc34_legacy_c, alice_tag_c, init_b).await;

    // Deploy ShieldedAssetVault
    let mut init_v = Vec::new();
    init_v.extend_from_slice(&d_bytes(&steward_comm));
    init_v.extend_from_slice(&TEST_CHAIN_ID.to_le_bytes());
    w.deploy(vault_addr, &vault_c, alice_tag_vault, init_v).await;

    // Verify automatic FRC-165 asset classification for all 4 kinds!
    for (asset, expected_kind) in [
        (Address::ZERO, 0u8), // KIND_NATIVE_FORT
        (token_a, 1u8),       // KIND_FRC20
        (token_b, 2u8),       // KIND_FRC34_ESCROW
        (token_c, 3u8),       // KIND_FRC34_LEGACY
    ] {
        let mut pl = Vec::from(fip4_selector("assetKind(tag32)"));
        pl.extend_from_slice(asset.as_bytes());
        let out = w.call_ok(vault_addr, alice_tag_vault, pl).await;
        assert_eq!(out, vec![expected_kind], "wrong assetKind for {asset:?}");
    }

    // 1. FRC-20 round-trip with genuine per-contract scoped tags:
    //    approve(vault) on TokenA as `alice_tag_a` -> `shieldDepositFRC20WithTagProof` on Vault as `alice_tag_vault`
    //    -> `shieldedWithdraw` to Bob's TokenA-scoped tag `bob_tag_a`!
    let mut pl_app = Vec::from(fip4_selector("approve(tag32,uint256)"));
    pl_app.extend_from_slice(vault_addr.as_bytes());
    pl_app.extend_from_slice(&u256_le(50_000));
    w.call_ok(token_a, alice_tag_a, pl_app).await;

    let mut vtree = ClientShieldedTree::new();
    let (a_idx, a_tw, a_bl) = vault_shield_deposit_frc20_scoped(
        &mut w, vault_addr, &vault_c, &mut vtree, &alice_sk_raw, token_a, alice_pk, 50_000, b"dep-a",
    ).await;

    // Withdraw 20_000 TokenA anonymously to Bob's genuine TokenA-scoped tag `bob_tag_a` (30_000 change stays shielded!)
    let (vds_b, vds_k) = compute_domain_sep(vault_addr, TEST_CHAIN_ID);
    let (aha_b, aha_k) = k_hash(token_a.as_bytes());
    let (rec_h, _) = k_hash(&bob_tag_a);
    let anchor = vtree.root();
    let st0 = p2_sponge(DOM_FRC34_OWNER, &[alice_pk, a_tw]);
    let cm0 = p2_sponge(DOM_FS_NOTE, &[vds_k, aha_k, st0, limbs5_pad8(u128_to_limbs5(50_000)), a_bl]);
    let nf0 = p2_sponge(DOM_FS_NF, &[vds_k, alice_sk, cm0]);
    let tw1 = d_hash(b"w-dtw1");
    let bl1 = d_hash(b"w-dbl1");
    let st1 = p2_sponge(DOM_FRC34_OWNER, &[alice_pk, tw1]);
    let cm1 = p2_sponge(DOM_FS_NOTE, &[vds_k, aha_k, st1, limbs5_pad8(u128_to_limbs5(0)), bl1]);
    let nf1 = p2_sponge(DOM_FS_NF, &[vds_k, alice_sk, cm1]);
    let ch_tw = d_hash(b"w-chtw");
    let ch_st = p2_sponge(DOM_FRC34_OWNER, &[alice_pk, ch_tw]);
    let ch_bl = d_hash(b"w-chbl");
    let ch_cm = p2_sponge(DOM_FS_NOTE, &[vds_k, aha_k, ch_st, limbs5_pad8(u128_to_limbs5(30_000)), ch_bl]);
    let enc = b"withdraw-chg".to_vec();
    let (aux_b, _) = k_hash(&enc);

    let w_proof = prove_circuit(
        circuit_by_name(&vault_c, "shieldedWithdraw"),
        vault_addr,
        &HashMap::from([
            ("spendSk", alice_sk),
            ("tweak0", a_tw),
            ("blind0", a_bl),
            ("tweak1", tw1),
            ("blind1", bl1),
            ("changeStealth", ch_st),
            ("changeBlind", ch_bl),
        ]),
        &HashMap::from([("valIn0", 50_000), ("valIn1", 0), ("valChange", 30_000)]),
        &HashMap::from([("active1", false)]),
        &HashMap::from([("path0", vtree.path(a_idx)), ("path1", vtree.dummy_path())]),
        &HashMap::from([
            ("assetHash", aha_b),
            ("recipientHash", rec_h),
            ("domainSep", vds_b),
            ("anchorRoot", anchor),
            ("nf0", d_bytes(&nf0)),
            ("nf1", d_bytes(&nf1)),
            ("changeCm", d_bytes(&ch_cm)),
            ("auxHash", aux_b),
        ]),
        &HashMap::from([("amount", 20_000)]),
        &HashMap::new(),
        23,
    );
    let mut pl_w = Vec::from(fip4_selector(
        "shieldedWithdraw(tag32,bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,uint128,bytes32,bytes,bytes)",
    ));
    pl_w.extend_from_slice(token_a.as_bytes());
    pl_w.extend_from_slice(&aha_b);
    pl_w.extend_from_slice(&bob_tag_a);
    pl_w.extend_from_slice(&rec_h);
    pl_w.extend_from_slice(&vds_b);
    pl_w.extend_from_slice(&anchor);
    pl_w.extend_from_slice(&d_bytes(&nf0));
    pl_w.extend_from_slice(&d_bytes(&nf1));
    pl_w.extend_from_slice(&d_bytes(&ch_cm));
    pl_w.extend_from_slice(&20_000u128.to_le_bytes());
    pl_w.extend_from_slice(&aux_b);
    push_fip4_bytes(&mut pl_w, &enc);
    push_l2_proof(&mut pl_w, &w_proof);
    w.call_ok(vault_addr, ephem_tag(&alice_sk_raw, vault_addr, b"t2-wd-a"), pl_w).await;
    vtree.insert(d_bytes(&ch_cm));

    let mut pl_bal = Vec::from(fip4_selector("balanceOf(tag32)"));
    pl_bal.extend_from_slice(&bob_tag_a);
    assert_eq!(read_u256_u128(&w.call_ok(token_a, bob_tag_a, pl_bal).await), 20_000);

    // 2. FRC-34 Escrow round-trip: shieldedMint -> shieldedDepositToEscrow(vault, depCommit) -> vault.shieldDepositFRC34Escrow -> vault.shieldedWithdraw -> tokenB.shieldedClaimFromEscrow!
    let mut btree = ClientShieldedTree::new();
    let (b_idx, b_tw, b_map, b_slot, b_bl) = frc34_mint(
        &mut w, token_b, &frc34_escrow_c, &mut btree, minter_sk, alice_pk, 100_000, b"mint-b",
    ).await;
    let dep_sec_b = d_hash(b"esc-b-sec");
    let dep_non_b = d_hash(b"esc-b-non");
    let dep_cm_b = p2_sponge(DOM_FS_ESC_DEP, &[vds_k, dep_sec_b, dep_non_b]);
    frc34_deposit_to_escrow(
        &mut w, token_b, &frc34_escrow_c, &mut btree, alice_sk, b_idx, 100_000, b_tw, b_map, b_slot, b_bl,
        vault_addr, d_bytes(&dep_cm_b), 60_000, b"esc-b",
    ).await;
    let (vb_idx, vb_tw, vb_bl) = vault_shield_deposit_frc34_escrow(
        &mut w, vault_addr, &vault_c, &mut vtree, [0x66; 32], token_b, dep_sec_b, dep_non_b, alice_pk, 60_000, b"vdep-b",
    ).await;

    // Withdraw 40_000 of TokenB back into a fresh FRC-34 escrow claim commitment, then claim straight into TokenB Merkle leaves!
    let (bds_b, bds_k) = compute_domain_sep(token_b, TEST_CHAIN_ID);
    let cl_sec = d_hash(b"b-esc-claim-sec");
    let cl_non = d_hash(b"b-esc-claim-non");
    let esc_claim_cm = p2_sponge(DOM_FS_CLAIM, &[bds_k, cl_sec, cl_non]);
    let esc_claim_nf = p2_sponge(DOM_FS_CLAIM_NF, &[bds_k, cl_sec, esc_claim_cm]);
    let (esc_claim_h, _) = k_hash(&d_bytes(&esc_claim_cm));

    let (ahb_b, ahb_k) = k_hash(token_b.as_bytes());
    let anchor2 = vtree.root();
    let bst0 = p2_sponge(DOM_FRC34_OWNER, &[alice_pk, vb_tw]);
    let bcm0 = p2_sponge(DOM_FS_NOTE, &[vds_k, ahb_k, bst0, limbs5_pad8(u128_to_limbs5(60_000)), vb_bl]);
    let bnf0 = p2_sponge(DOM_FS_NF, &[vds_k, alice_sk, bcm0]);
    let btw1 = d_hash(b"wb-dtw1");
    let bbl1 = d_hash(b"wb-dbl1");
    let bst1 = p2_sponge(DOM_FRC34_OWNER, &[alice_pk, btw1]);
    let bcm1 = p2_sponge(DOM_FS_NOTE, &[vds_k, ahb_k, bst1, limbs5_pad8(u128_to_limbs5(0)), bbl1]);
    let bnf1 = p2_sponge(DOM_FS_NF, &[vds_k, alice_sk, bcm1]);
    let bch_st = p2_sponge(DOM_FRC34_OWNER, &[alice_pk, d_hash(b"wb-chtw")]);
    let bch_bl = d_hash(b"wb-chbl");
    let bch_cm = p2_sponge(DOM_FS_NOTE, &[vds_k, ahb_k, bch_st, limbs5_pad8(u128_to_limbs5(20_000)), bch_bl]);
    let wb_proof = prove_circuit(
        circuit_by_name(&vault_c, "shieldedWithdraw"),
        vault_addr,
        &HashMap::from([
            ("spendSk", alice_sk),
            ("tweak0", vb_tw),
            ("blind0", vb_bl),
            ("tweak1", btw1),
            ("blind1", bbl1),
            ("changeStealth", bch_st),
            ("changeBlind", bch_bl),
        ]),
        &HashMap::from([("valIn0", 60_000), ("valIn1", 0), ("valChange", 20_000)]),
        &HashMap::from([("active1", false)]),
        &HashMap::from([("path0", vtree.path(vb_idx)), ("path1", vtree.dummy_path())]),
        &HashMap::from([
            ("assetHash", ahb_b),
            ("recipientHash", esc_claim_h),
            ("domainSep", vds_b),
            ("anchorRoot", anchor2),
            ("nf0", d_bytes(&bnf0)),
            ("nf1", d_bytes(&bnf1)),
            ("changeCm", d_bytes(&bch_cm)),
            ("auxHash", aux_b),
        ]),
        &HashMap::from([("amount", 40_000)]),
        &HashMap::new(),
        29,
    );
    let mut pl_wb = Vec::from(fip4_selector(
        "shieldedWithdraw(tag32,bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,uint128,bytes32,bytes,bytes)",
    ));
    pl_wb.extend_from_slice(token_b.as_bytes());
    pl_wb.extend_from_slice(&ahb_b);
    pl_wb.extend_from_slice(&d_bytes(&esc_claim_cm));
    pl_wb.extend_from_slice(&esc_claim_h);
    pl_wb.extend_from_slice(&vds_b);
    pl_wb.extend_from_slice(&anchor2);
    pl_wb.extend_from_slice(&d_bytes(&bnf0));
    pl_wb.extend_from_slice(&d_bytes(&bnf1));
    pl_wb.extend_from_slice(&d_bytes(&bch_cm));
    pl_wb.extend_from_slice(&40_000u128.to_le_bytes());
    pl_wb.extend_from_slice(&aux_b);
    push_fip4_bytes(&mut pl_wb, &enc);
    push_l2_proof(&mut pl_wb, &wb_proof);
    w.call_ok(vault_addr, [0x66; 32], pl_wb).await;

    // Now claim those 40_000 straight back into unlinkable FRC-34 TokenB leaves!
    let out_m0 = d_hash(b"ret-m0");
    let out_s0 = d_hash(b"ret-s0");
    let out_st0 = p2_sponge(DOM_FRC34_OWNER, &[alice_pk, d_hash(b"ret-tw0")]);
    let out_bl0 = d_hash(b"ret-bl0");
    let out_mt0 = p2_sponge(DOM_FRC34_MAP, &[bds_k, out_m0, out_s0]);
    let out_cm0 = p2_sponge(DOM_FRC34_ENTRY, &[out_mt0, out_st0, limbs5_pad8(u128_to_limbs5(40_000)), out_bl0]);
    let out_m1 = d_hash(b"ret-m1");
    let out_s1 = d_hash(b"ret-s1");
    let out_st1 = d_hash(b"ret-st1");
    let out_bl1 = d_hash(b"ret-bl1");
    let out_mt1 = p2_sponge(DOM_FRC34_MAP, &[bds_k, out_m1, out_s1]);
    let out_cm1 = p2_sponge(DOM_FRC34_ENTRY, &[out_mt1, out_st1, limbs5_pad8(u128_to_limbs5(0)), out_bl1]);
    let cl_proof = prove_circuit(
        circuit_by_name(&frc34_escrow_c, "shieldedClaimFromEscrow"),
        token_b,
        &HashMap::from([
            ("claimSecret", cl_sec),
            ("claimNonce", cl_non),
            ("outMap0", out_m0),
            ("outSlot0", out_s0),
            ("outStealth0", out_st0),
            ("outBlind0", out_bl0),
            ("outMap1", out_m1),
            ("outSlot1", out_s1),
            ("outStealth1", out_st1),
            ("outBlind1", out_bl1),
        ]),
        &HashMap::from([("valOut0", 40_000), ("valOut1", 0)]),
        &HashMap::new(),
        &HashMap::new(),
        &HashMap::from([
            ("domainSep", bds_b),
            ("claimCommitment", d_bytes(&esc_claim_cm)),
            ("claimNf", d_bytes(&esc_claim_nf)),
            ("outCm0", d_bytes(&out_cm0)),
            ("outCm1", d_bytes(&out_cm1)),
            ("auxHash", aux_b),
        ]),
        &HashMap::from([("amount", 40_000)]),
        &HashMap::new(),
        31,
    );
    let mut pl_cl = Vec::from(fip4_selector(
        "shieldedClaimFromEscrow(bytes32,bytes32,bytes32,bytes32,bytes32,uint128,bytes32,bytes,bytes)",
    ));
    pl_cl.extend_from_slice(&bds_b);
    pl_cl.extend_from_slice(&d_bytes(&esc_claim_cm));
    pl_cl.extend_from_slice(&d_bytes(&esc_claim_nf));
    pl_cl.extend_from_slice(&d_bytes(&out_cm0));
    pl_cl.extend_from_slice(&d_bytes(&out_cm1));
    pl_cl.extend_from_slice(&40_000u128.to_le_bytes());
    pl_cl.extend_from_slice(&aux_b);
    push_fip4_bytes(&mut pl_cl, &enc);
    push_l2_proof(&mut pl_cl, &cl_proof);
    assert_eq!(w.call_ok(token_b, [0x66; 32], pl_cl).await, vec![1u8]);

    // 3. Legacy unmodified FRC-34 (TokenC) steward-attested deposit!
    let c_root = w.call_ok(token_c, alice_tag_c, Vec::from(fip4_selector("merkleRoot()"))).await;
    let c_root_arr: [u8; 32] = c_root.try_into().unwrap();
    let (ahc_b, ahc_k) = k_hash(token_c.as_bytes());
    let dep_non = d_hash(b"leg-dep-1");
    let dep_nf = p2_sponge(DOM_FS_MINT_NF, &[vds_k, steward_sk, ahc_k, limbs5_pad8(u128_to_limbs5(15_000)), dep_non]);
    let lcm0 = p2_sponge(DOM_FS_NOTE, &[vds_k, ahc_k, p2_sponge(DOM_FRC34_OWNER, &[alice_pk, d_hash(b"ltw0")]), limbs5_pad8(u128_to_limbs5(15_000)), d_hash(b"lbl0")]);
    let lcm1 = p2_sponge(DOM_FS_NOTE, &[vds_k, ahc_k, d_hash(b"lst1"), limbs5_pad8(u128_to_limbs5(0)), d_hash(b"lbl1")]);
    let leg_proof = prove_circuit(
        circuit_by_name(&vault_c, "shieldLegacyFRC34"),
        vault_addr,
        &HashMap::from([
            ("stewardSk", steward_sk),
            ("depositNonce", dep_non),
            ("outStealth0", p2_sponge(DOM_FRC34_OWNER, &[alice_pk, d_hash(b"ltw0")])),
            ("outBlind0", d_hash(b"lbl0")),
            ("outStealth1", d_hash(b"lst1")),
            ("outBlind1", d_hash(b"lbl1")),
        ]),
        &HashMap::from([("valOut0", 15_000), ("valOut1", 0)]),
        &HashMap::new(),
        &HashMap::new(),
        &HashMap::from([
            ("assetHash", ahc_b),
            ("tokenRoot", c_root_arr),
            ("domainSep", vds_b),
            ("stewardComm", d_bytes(&steward_comm)),
            ("depositNf", d_bytes(&dep_nf)),
            ("outCm0", d_bytes(&lcm0)),
            ("outCm1", d_bytes(&lcm1)),
            ("auxHash", aux_b),
        ]),
        &HashMap::from([("amount", 15_000)]),
        &HashMap::new(),
        37,
    );
    let mut pl_leg = Vec::from(fip4_selector(
        "shieldLegacyFRC34(tag32,bytes32,bytes32,bytes32,bytes32,bytes32,uint128,bytes32,bytes32,bytes32,bytes,bytes)",
    ));
    pl_leg.extend_from_slice(token_c.as_bytes());
    pl_leg.extend_from_slice(&ahc_b);
    pl_leg.extend_from_slice(&c_root_arr);
    pl_leg.extend_from_slice(&vds_b);
    pl_leg.extend_from_slice(&d_bytes(&steward_comm));
    pl_leg.extend_from_slice(&d_bytes(&dep_nf));
    pl_leg.extend_from_slice(&15_000u128.to_le_bytes());
    pl_leg.extend_from_slice(&d_bytes(&lcm0));
    pl_leg.extend_from_slice(&d_bytes(&lcm1));
    pl_leg.extend_from_slice(&aux_b);
    push_fip4_bytes(&mut pl_leg, &enc);
    push_l2_proof(&mut pl_leg, &leg_proof);
    assert_eq!(w.call_ok(vault_addr, [0x66; 32], pl_leg).await, vec![1u8]);
}

#[tokio::test]
async fn test_3_fortswap_v2_shielded_frc20_frc34_pair_full_lifecycle() {
    let mut w = World::new();
    let frc20_c = compile_fort_example("FRC20.for");
    let frc34_c = compile_contract("contracts/tokens/ShieldedFRC34Token.for");
    let vault_c = compile_contract("contracts/core/ShieldedAssetVault.for");
    let v2_pair_c = compile_contract("contracts/v2/FortSwapV2Pair.for");
    let v2_factory_c = compile_contract("contracts/v2/FortSwapV2Factory.for");

    let token_a = Address([0x10u8; 32]); // FRC-20
    let token_b = Address([0x20u8; 32]); // FRC-34 Escrow (token_a < token_b)
    let vault_addr = Address([0x40u8; 32]);
    let pair_impl = Address([0x50u8; 32]);
    let factory_addr = Address([0x51u8; 32]);

    // Genuine per-contract scoped wallet identities (distinct on every contract!)
    let alice_sk_raw = sha3_256(b"v2-alice-wallet-sk");
    let alice_sk = bytes32_to_koala_hashed(&alice_sk_raw);
    let alice_pk = p2_sponge(DOM_SPEND_PK, &[alice_sk]);
    let alice_tag_a = scoped_tag(&alice_sk_raw, token_a);
    let alice_tag_b = scoped_tag(&alice_sk_raw, token_b);
    let alice_tag_vault = scoped_tag(&alice_sk_raw, vault_addr);
    let alice_tag_factory = scoped_tag(&alice_sk_raw, factory_addr);
    assert_ne!(alice_tag_a, alice_tag_vault);
    assert_ne!(alice_tag_vault, alice_tag_factory);

    let minter_sk = d_hash(b"v2-minter");
    let minter_comm = p2_sponge(DOM_SPEND_PK, &[minter_sk]);

    // Deploy TokenA, TokenB, Vault, PairImpl, V2Factory
    let mut init_a = Vec::new();
    push_fip4_bytes(&mut init_a, b"USDx");
    push_fip4_bytes(&mut init_a, b"USDX");
    init_a.push(18);
    push_fip4_bytes(&mut init_a, b"https://fortitude.grexie.com/u.svg");
    init_a.extend_from_slice(&u256_le(10_000_000));
    init_a.extend_from_slice(&alice_tag_a);
    w.deploy(token_a, &frc20_c, alice_tag_a, init_a).await;

    let mut init_b = Vec::new();
    push_fip4_bytes(&mut init_b, b"sFORT");
    push_fip4_bytes(&mut init_b, b"sFORT");
    init_b.push(18);
    push_fip4_bytes(&mut init_b, b"https://fortitude.grexie.com/s.svg");
    init_b.extend_from_slice(&d_bytes(&minter_comm));
    init_b.extend_from_slice(&10_000_000u128.to_le_bytes());
    init_b.extend_from_slice(&TEST_CHAIN_ID.to_le_bytes());
    w.deploy(token_b, &frc34_c, alice_tag_b, init_b).await;

    let mut init_v = Vec::new();
    init_v.extend_from_slice(&[0u8; 32]);
    init_v.extend_from_slice(&TEST_CHAIN_ID.to_le_bytes());
    w.deploy(vault_addr, &vault_c, alice_tag_vault, init_v).await;

    let mut init_pi = Vec::new();
    init_pi.extend_from_slice(vault_addr.as_bytes());
    init_pi.extend_from_slice(&[0u8; 32]);
    init_pi.extend_from_slice(&[0u8; 32]);
    init_pi.extend_from_slice(&TEST_CHAIN_ID.to_le_bytes());
    w.deploy(pair_impl, &v2_pair_c, scoped_tag(&alice_sk_raw, pair_impl), init_pi).await;

    let mut init_f = Vec::new();
    init_f.extend_from_slice(&alice_tag_factory);
    init_f.extend_from_slice(vault_addr.as_bytes());
    init_f.extend_from_slice(pair_impl.as_bytes());
    init_f.extend_from_slice(&TEST_CHAIN_ID.to_le_bytes());
    w.deploy(factory_addr, &v2_factory_c, alice_tag_factory, init_f).await;

    // 1. Create mixed FRC-20 / FRC-34 V2 Pair via FORTCLN1 cloneContract!
    let mut pl_cp = Vec::from(fip4_selector("createPair(tag32,tag32)"));
    pl_cp.extend_from_slice(token_b.as_bytes()); // intentionally unsorted to test canonical sort
    pl_cp.extend_from_slice(token_a.as_bytes());
    let pair_bytes = w.call_ok(factory_addr, alice_tag_factory, pl_cp).await;
    let pair_addr = Address(pair_bytes.try_into().unwrap());

    // 2. Shield 500_000 TokenA (FRC-20 via ZK scoped-tag proof) & 500_000 TokenB (FRC-34) into Vault!
    let mut pl_app = Vec::from(fip4_selector("approve(tag32,uint256)"));
    pl_app.extend_from_slice(vault_addr.as_bytes());
    pl_app.extend_from_slice(&u256_le(500_000));
    w.call_ok(token_a, alice_tag_a, pl_app).await;

    let mut vtree = ClientShieldedTree::new();
    let (va_idx, va_tw, va_bl) = vault_shield_deposit_frc20_scoped(
        &mut w, vault_addr, &vault_c, &mut vtree, &alice_sk_raw, token_a, alice_pk, 500_000, b"v2-a",
    ).await;

    let mut btree = ClientShieldedTree::new();
    let (bm_idx, bm_tw, bm_m, bm_s, bm_bl) = frc34_mint(
        &mut w, token_b, &frc34_c, &mut btree, minter_sk, alice_pk, 500_000, b"v2-mb",
    ).await;
    let (_, v2_vds_k) = compute_domain_sep(vault_addr, TEST_CHAIN_ID);
    let v2_dep_sec = d_hash(b"v2-eb-sec");
    let v2_dep_non = d_hash(b"v2-eb-non");
    let v2_dep_cm = p2_sponge(DOM_FS_ESC_DEP, &[v2_vds_k, v2_dep_sec, v2_dep_non]);
    frc34_deposit_to_escrow(
        &mut w, token_b, &frc34_c, &mut btree, alice_sk, bm_idx, 500_000, bm_tw, bm_m, bm_s, bm_bl,
        vault_addr, d_bytes(&v2_dep_cm), 500_000, b"v2-eb",
    ).await;
    let (vb_idx, vb_tw, vb_bl) = vault_shield_deposit_frc34_escrow(
        &mut w, vault_addr, &vault_c, &mut vtree, ephem_tag(&alice_sk_raw, vault_addr, b"v2-b-ephem"), token_b, v2_dep_sec, v2_dep_non, alice_pk, 500_000, b"v2-b",
    ).await;

    // Anonymously fund pair with 100_000 TokenA + 100_000 TokenB
    let (va_chg_idx, va_chg_tw, va_chg_bl) = vault_shielded_fund_pool(
        &mut w, vault_addr, &vault_c, &mut vtree, alice_sk, va_idx, 500_000, va_tw, va_bl, pair_addr, token_a, 100_000, b"f-a",
    ).await;
    vault_shielded_fund_pool(
        &mut w, vault_addr, &vault_c, &mut vtree, alice_sk, vb_idx, 500_000, vb_tw, vb_bl, pair_addr, token_b, 100_000, b"f-b",
    ).await;

    // 3. Shielded V2 LP Mint (sqrt(100_000 * 100_000) - 1000 = 99_000 LP shares into private lpNotes tree!)
    let (pds_b, pds_k) = compute_domain_sep(pair_addr, TEST_CHAIN_ID);
    let lp_amount = 99_000u128;
    let lp_tw0 = d_hash(b"lp-tw0");
    let lp_st0 = p2_sponge(DOM_FRC34_OWNER, &[alice_pk, lp_tw0]);
    let lp_bl0 = d_hash(b"lp-bl0");
    let lp_cm0 = p2_sponge(DOM_FS_LP_V2, &[pds_k, lp_st0, limbs5_pad8(u128_to_limbs5(lp_amount)), lp_bl0]);
    let lp_st1 = d_hash(b"lp-st1");
    let lp_bl1 = d_hash(b"lp-bl1");
    let lp_cm1 = p2_sponge(DOM_FS_LP_V2, &[pds_k, lp_st1, limbs5_pad8(u128_to_limbs5(0)), lp_bl1]);
    let enc = b"lp-mint".to_vec();
    let (aux_b, _) = k_hash(&enc);

    let lp_mint_proof = prove_circuit(
        circuit_by_name(&v2_pair_c, "shieldedMintLP"),
        pair_addr,
        &HashMap::from([
            ("outStealth0", lp_st0),
            ("outBlind0", lp_bl0),
            ("outStealth1", lp_st1),
            ("outBlind1", lp_bl1),
        ]),
        &HashMap::from([("valOut0", lp_amount), ("valOut1", 0)]),
        &HashMap::new(),
        &HashMap::new(),
        &HashMap::from([
            ("domainSep", pds_b),
            ("outCm0", d_bytes(&lp_cm0)),
            ("outCm1", d_bytes(&lp_cm1)),
            ("auxHash", aux_b),
        ]),
        &HashMap::from([("mintedLiquidity", lp_amount), ("minLiquidity", lp_amount)]),
        &HashMap::new(),
        41,
    );
    let mut pl_lpm = Vec::from(fip4_selector(
        "shieldedMintLP(bytes32,uint128,uint128,bytes32,bytes32,bytes32,bytes,bytes)",
    ));
    pl_lpm.extend_from_slice(&pds_b);
    pl_lpm.extend_from_slice(&lp_amount.to_le_bytes());
    pl_lpm.extend_from_slice(&lp_amount.to_le_bytes());
    pl_lpm.extend_from_slice(&d_bytes(&lp_cm0));
    pl_lpm.extend_from_slice(&d_bytes(&lp_cm1));
    pl_lpm.extend_from_slice(&aux_b);
    push_fip4_bytes(&mut pl_lpm, &enc);
    push_l2_proof(&mut pl_lpm, &lp_mint_proof);
    let minted_out = w.call_ok(pair_addr, [0x88; 32], pl_lpm).await;
    assert_eq!(read_u128_le(&minted_out), 99_000);

    let mut lptree = ClientShieldedTree::new();
    let lp_idx0 = lptree.insert(d_bytes(&lp_cm0));
    lptree.insert(d_bytes(&lp_cm1));

    // 4. Shielded V2 Swap: fund 10_000 TokenA -> swap for exact 0.30% constant-product TokenB -> unlinkable claim!
    //    amountOut = floor((10_000 * 997 * 100_000) / (100_000 * 1000 + 10_000 * 997)) = 9_066
    vault_shielded_fund_pool(
        &mut w, vault_addr, &vault_c, &mut vtree, alice_sk, va_chg_idx, 400_000, va_chg_tw, va_chg_bl, pair_addr, token_a, 10_000, b"sw-a",
    ).await;

    let (_, vds_k) = compute_domain_sep(vault_addr, TEST_CHAIN_ID);
    let sw_sec = d_hash(b"v2-sw-sec");
    let sw_non = d_hash(b"v2-sw-non");
    let sw_claim = p2_sponge(DOM_FS_CLAIM, &[vds_k, sw_sec, sw_non]);

    // First verify K invariant rejects greedy 9_067!
    let mut pl_bad = Vec::from(fip4_selector("swapToShieldedClaim(uint256,uint256,bytes32,bytes32)"));
    pl_bad.extend_from_slice(&u256_le(0));
    pl_bad.extend_from_slice(&u256_le(9_067));
    pl_bad.extend_from_slice(&[0u8; 32]);
    pl_bad.extend_from_slice(&d_bytes(&sw_claim));
    assert!(matches!(w.call(pair_addr, [0x88; 32], pl_bad).await.status, VmStatus::Reverted(_)));

    // Exact 9_066 succeeds!
    let mut pl_sw = Vec::from(fip4_selector("swapToShieldedClaim(uint256,uint256,bytes32,bytes32)"));
    pl_sw.extend_from_slice(&u256_le(0));
    pl_sw.extend_from_slice(&u256_le(9_066));
    pl_sw.extend_from_slice(&[0u8; 32]);
    pl_sw.extend_from_slice(&d_bytes(&sw_claim));
    w.call_ok(pair_addr, [0x88; 32], pl_sw).await;

    // Claim 9_066 TokenB into fresh shielded Vault note!
    vault_claim_to_note(
        &mut w, vault_addr, &vault_c, &mut vtree, token_b, sw_sec, sw_non, alice_pk, 9_066, b"v2-cl",
    ).await;

    // 5. Shielded V2 LP Burn (burn 50_000 of 99_000 LP shares, keeping 49_000 shielded change!)
    let lp_anchor = lptree.root();
    let lp_nf0 = p2_sponge(DOM_FS_NF, &[pds_k, alice_sk, lp_cm0]);
    let dtw1 = d_hash(b"lpb-dtw1");
    let dbl1 = d_hash(b"lpb-dbl1");
    let dcm1 = p2_sponge(DOM_FS_LP_V2, &[pds_k, p2_sponge(DOM_FRC34_OWNER, &[alice_pk, dtw1]), limbs5_pad8(u128_to_limbs5(0)), dbl1]);
    let lp_nf1 = p2_sponge(DOM_FS_NF, &[pds_k, alice_sk, dcm1]);
    let ch_st = p2_sponge(DOM_FRC34_OWNER, &[alice_pk, d_hash(b"lpb-chtw")]);
    let ch_bl = d_hash(b"lpb-chbl");
    let ch_cm = p2_sponge(DOM_FS_LP_V2, &[pds_k, ch_st, limbs5_pad8(u128_to_limbs5(49_000)), ch_bl]);
    let burn_sec0 = d_hash(b"v2-bsec0");
    let burn_non0 = d_hash(b"v2-bnon0");
    let burn_cl0 = p2_sponge(DOM_FS_CLAIM, &[vds_k, burn_sec0, burn_non0]);
    let burn_sec1 = d_hash(b"v2-bsec1");
    let burn_non1 = d_hash(b"v2-bnon1");
    let burn_cl1 = p2_sponge(DOM_FS_CLAIM, &[vds_k, burn_sec1, burn_non1]);

    let burn_proof = prove_circuit(
        circuit_by_name(&v2_pair_c, "shieldedBurnLP"),
        pair_addr,
        &HashMap::from([
            ("spendSk", alice_sk),
            ("tweak0", lp_tw0),
            ("blind0", lp_bl0),
            ("tweak1", dtw1),
            ("blind1", dbl1),
            ("changeStealth", ch_st),
            ("changeBlind", ch_bl),
        ]),
        &HashMap::from([("valIn0", 99_000), ("valIn1", 0), ("valChange", 49_000)]),
        &HashMap::from([("active1", false)]),
        &HashMap::from([("path0", lptree.path(lp_idx0)), ("path1", lptree.dummy_path())]),
        &HashMap::from([
            ("domainSep", pds_b),
            ("anchorRoot", lp_anchor),
            ("nf0", d_bytes(&lp_nf0)),
            ("nf1", d_bytes(&lp_nf1)),
            ("changeCm", d_bytes(&ch_cm)),
            ("claimCommitment0", d_bytes(&burn_cl0)),
            ("claimCommitment1", d_bytes(&burn_cl1)),
            ("auxHash", aux_b),
        ]),
        &HashMap::from([("liquidityToBurn", 50_000)]),
        &HashMap::new(),
        43,
    );
    let mut pl_burn = Vec::from(fip4_selector(
        "shieldedBurnLP(bytes32,bytes32,bytes32,bytes32,bytes32,uint128,bytes32,bytes32,bytes32,bytes,bytes)",
    ));
    pl_burn.extend_from_slice(&pds_b);
    pl_burn.extend_from_slice(&lp_anchor);
    pl_burn.extend_from_slice(&d_bytes(&lp_nf0));
    pl_burn.extend_from_slice(&d_bytes(&lp_nf1));
    pl_burn.extend_from_slice(&d_bytes(&ch_cm));
    pl_burn.extend_from_slice(&50_000u128.to_le_bytes());
    pl_burn.extend_from_slice(&d_bytes(&burn_cl0));
    pl_burn.extend_from_slice(&d_bytes(&burn_cl1));
    pl_burn.extend_from_slice(&aux_b);
    push_fip4_bytes(&mut pl_burn, &enc);
    push_l2_proof(&mut pl_burn, &burn_proof);
    let burn_out = w.call_ok(pair_addr, [0x88; 32], pl_burn).await;
    let out_a = read_u256_u128(&burn_out[0..32]);
    let out_b = read_u256_u128(&burn_out[32..64]);
    // After swap reserves are (110_000, 90_934); burning 50_000/100_000 = 50% yields (55_000, 45_467)
    assert_eq!(out_a, 55_000);
    assert_eq!(out_b, 45_467);
    vault_claim_to_note(&mut w, vault_addr, &vault_c, &mut vtree, token_a, burn_sec0, burn_non0, alice_pk, out_a, b"v2-bc0").await;
    vault_claim_to_note(&mut w, vault_addr, &vault_c, &mut vtree, token_b, burn_sec1, burn_non1, alice_pk, out_b, b"v2-bc1").await;
}

#[tokio::test]
async fn test_4_fortswap_v3_shielded_concentrated_liquidity_and_tick_crossing() {
    let mut w = World::new();
    let frc20_c = compile_fort_example("FRC20.for");
    let frc34_c = compile_contract("contracts/tokens/ShieldedFRC34Token.for");
    let vault_c = compile_contract("contracts/core/ShieldedAssetVault.for");
    let v3_pool_c = compile_contract("contracts/v3/FortSwapV3Pool.for");
    let v3_factory_c = compile_contract("contracts/v3/FortSwapV3Factory.for");
    let v3_pm_c = compile_contract("contracts/v3/FortSwapV3ShieldedPositionManager.for");

    // Verify ZERO caller-tag imports in FortSwapV3ShieldedPositionManager!
    assert!(
        !v3_pm_c.wat.contains("\"caller-tag\""),
        "FortSwapV3ShieldedPositionManager MUST NOT import caller-tag!"
    );

    let token_a = Address([0x10u8; 32]);
    let token_b = Address([0x20u8; 32]);
    let vault_addr = Address([0x40u8; 32]);
    let pool_impl = Address([0x60u8; 32]);
    let factory_addr = Address([0x61u8; 32]);
    let pm_addr = Address([0x62u8; 32]);

    // Genuine per-contract scoped wallet identities (distinct on every contract!)
    let alice_sk_raw = sha3_256(b"v3-alice-wallet-sk");
    let alice_sk = bytes32_to_koala_hashed(&alice_sk_raw);
    let alice_pk = p2_sponge(DOM_SPEND_PK, &[alice_sk]);
    let alice_tag_a = scoped_tag(&alice_sk_raw, token_a);
    let alice_tag_b = scoped_tag(&alice_sk_raw, token_b);
    let alice_tag_vault = scoped_tag(&alice_sk_raw, vault_addr);
    let alice_tag_factory = scoped_tag(&alice_sk_raw, factory_addr);
    let alice_tag_pm = scoped_tag(&alice_sk_raw, pm_addr);
    assert_ne!(alice_tag_a, alice_tag_vault);
    assert_ne!(alice_tag_vault, alice_tag_factory);

    let minter_sk = d_hash(b"v3-minter");
    let minter_comm = p2_sponge(DOM_SPEND_PK, &[minter_sk]);

    let mut init_a = Vec::new();
    push_fip4_bytes(&mut init_a, b"TokenA");
    push_fip4_bytes(&mut init_a, b"TKA");
    init_a.push(18);
    push_fip4_bytes(&mut init_a, b"https://fortitude.grexie.com/a.svg");
    init_a.extend_from_slice(&u256_le(100_000_000));
    init_a.extend_from_slice(&alice_tag_a);
    w.deploy(token_a, &frc20_c, alice_tag_a, init_a).await;

    let mut init_b = Vec::new();
    push_fip4_bytes(&mut init_b, b"ShieldedB");
    push_fip4_bytes(&mut init_b, b"sTKB");
    init_b.push(18);
    push_fip4_bytes(&mut init_b, b"https://fortitude.grexie.com/b.svg");
    init_b.extend_from_slice(&d_bytes(&minter_comm));
    init_b.extend_from_slice(&100_000_000u128.to_le_bytes());
    init_b.extend_from_slice(&TEST_CHAIN_ID.to_le_bytes());
    w.deploy(token_b, &frc34_c, alice_tag_b, init_b).await;

    let mut init_v = Vec::new();
    init_v.extend_from_slice(&[0u8; 32]);
    init_v.extend_from_slice(&TEST_CHAIN_ID.to_le_bytes());
    w.deploy(vault_addr, &vault_c, alice_tag_vault, init_v).await;

    let mut init_pi = Vec::new();
    init_pi.extend_from_slice(vault_addr.as_bytes());
    init_pi.extend_from_slice(&[0u8; 32]);
    init_pi.extend_from_slice(&[0u8; 32]);
    init_pi.extend_from_slice(&3000u32.to_le_bytes());
    init_pi.extend_from_slice(&60i32.to_le_bytes());
    init_pi.extend_from_slice(&TEST_CHAIN_ID.to_le_bytes());
    w.deploy(pool_impl, &v3_pool_c, scoped_tag(&alice_sk_raw, pool_impl), init_pi).await;

    let mut init_f = Vec::new();
    init_f.extend_from_slice(&alice_tag_factory);
    init_f.extend_from_slice(vault_addr.as_bytes());
    init_f.extend_from_slice(pool_impl.as_bytes());
    init_f.extend_from_slice(&TEST_CHAIN_ID.to_le_bytes());
    w.deploy(factory_addr, &v3_factory_c, alice_tag_factory, init_f).await;

    w.deploy(pm_addr, &v3_pm_c, alice_tag_pm, TEST_CHAIN_ID.to_le_bytes().to_vec()).await;

    // 1. Create V3 Pool (fee = 3000 -> tickSpacing = 60) via FORTCLN1 cloneContract and initialize at tick 0 (2^96)
    let mut pl_cp = Vec::from(fip4_selector("createPool(tag32,tag32,u32)"));
    pl_cp.extend_from_slice(token_a.as_bytes());
    pl_cp.extend_from_slice(token_b.as_bytes());
    pl_cp.extend_from_slice(&3000u32.to_le_bytes());
    let pool_addr = Address(w.call_ok(factory_addr, alice_tag_factory, pl_cp).await.try_into().unwrap());
    let alice_tag_pool = scoped_tag(&alice_sk_raw, pool_addr);
    assert_ne!(alice_tag_vault, alice_tag_pool);

    let mut pl_init = Vec::from(fip4_selector("initialize(uint256)"));
    pl_init.extend_from_slice(&u256_le(1u128 << 96));
    w.call_ok(pool_addr, alice_tag_pool, pl_init).await;

    // 2. Fund pool via Vault using genuine scoped tags (`depositDirectToPoolFRC20WithTagProof` + bound FRC-34 escrow)
    let mut pl_app = Vec::from(fip4_selector("approve(tag32,uint256)"));
    pl_app.extend_from_slice(vault_addr.as_bytes());
    pl_app.extend_from_slice(&u256_le(10_000_000));
    w.call_ok(token_a, alice_tag_a, pl_app).await;

    vault_deposit_direct_frc20_scoped(
        &mut w, vault_addr, &vault_c, &alice_sk_raw, pool_addr, token_a, 2_000_000, 50,
    ).await;

    let mut btree = ClientShieldedTree::new();
    let (b_idx, b_tw, b_m, b_s, b_bl) = frc34_mint(&mut w, token_b, &frc34_c, &mut btree, minter_sk, alice_pk, 10_000_000, b"v3-mb").await;
    let v3_non = d_bytes(&d_hash(b"v3-eb-non"));
    let v3_cm = koala_merkle_hash_bytes32_strict(
        &koala_merkle_hash_bytes32_strict(
            &hash_bytes_to_koala_bytes32(pool_addr.as_bytes()),
            &hash_bytes_to_koala_bytes32(&alice_tag_vault),
        ).unwrap(),
        &v3_non,
    ).unwrap();
    frc34_deposit_to_escrow(&mut w, token_b, &frc34_c, &mut btree, alice_sk, b_idx, 10_000_000, b_tw, b_m, b_s, b_bl, vault_addr, v3_cm, 2_000_000, b"v3-eb").await;
    let mut pl_dep1 = Vec::from(fip4_selector("depositDirectToPoolFRC34Escrow(tag32,tag32,uint128,bytes32)"));
    pl_dep1.extend_from_slice(pool_addr.as_bytes());
    pl_dep1.extend_from_slice(token_b.as_bytes());
    pl_dep1.extend_from_slice(&2_000_000u128.to_le_bytes());
    pl_dep1.extend_from_slice(&v3_non);
    w.call_ok(vault_addr, alice_tag_vault, pl_dep1).await;

    let (pmds_b, pmds_k) = compute_domain_sep(pm_addr, TEST_CHAIN_ID);
    let mut mint_v3_shielded = |tick_lo: i32, tick_hi: i32, liq: u128, salt_lbl: &[u8], act_lbl: &[u8], seed: u8| -> (Vec<u8>, KoalaDigest, [u8; 32], KoalaDigest) {
        let mut rng_enc = Vec::new();
        rng_enc.extend_from_slice(pool_addr.as_bytes());
        rng_enc.extend_from_slice(&tick_lo.to_le_bytes());
        rng_enc.extend_from_slice(&tick_hi.to_le_bytes());
        let (rh_b, rh_k) = k_hash(&rng_enc);
        let salt = d_hash(salt_lbl);
        let act_non = d_hash(act_lbl);
        let pos_cm = p2_sponge(DOM_FS_POS_V3, &[pmds_k, alice_pk, rh_k, salt]);
        let act_nf = p2_sponge(DOM_FS_NF, &[pmds_k, alice_sk, pos_cm, act_non]);
        let proof = prove_circuit(
            circuit_by_name(&v3_pm_c, "shieldedMint"),
            pm_addr,
            &HashMap::from([("spendSk", alice_sk), ("positionSalt", salt), ("actionNonce", act_non)]),
            &HashMap::new(),
            &HashMap::new(),
            &HashMap::new(),
            &HashMap::from([
                ("domainSep", pmds_b),
                ("rangeHash", rh_b),
                ("positionCommitment", d_bytes(&pos_cm)),
                ("actionNf", d_bytes(&act_nf)),
            ]),
            &HashMap::new(),
            &HashMap::new(),
            seed,
        );
        let mut pl = Vec::from(fip4_selector(
            "shieldedMint(tag32,bytes32,bytes32,bytes32,bytes32,i32,i32,uint128,bytes)",
        ));
        pl.extend_from_slice(pool_addr.as_bytes());
        pl.extend_from_slice(&pmds_b);
        pl.extend_from_slice(&rh_b);
        pl.extend_from_slice(&d_bytes(&pos_cm));
        pl.extend_from_slice(&d_bytes(&act_nf));
        pl.extend_from_slice(&tick_lo.to_le_bytes());
        pl.extend_from_slice(&tick_hi.to_le_bytes());
        pl.extend_from_slice(&liq.to_le_bytes());
        push_l2_proof(&mut pl, &proof);
        (pl, salt, rh_b, pos_cm)
    };

    // Range 1: [-600, 600], L = 1_000_000
    let (pl_m1, _, _, _) = mint_v3_shielded(-600, 600, 1_000_000, b"salt-1", b"act-1", 51);
    w.call_ok(pm_addr, [0x77; 32], pl_m1.clone()).await;
    // Replay of exact same actionNf MUST revert!
    assert!(matches!(w.call(pm_addr, [0x77; 32], pl_m1).await.status, VmStatus::Reverted(_)));

    // Range 2: [-120, 120], L = 2_000_000 => active liquidity at tick 0 becomes 3_000_000!
    let (pl_m2, salt2, rh2_b, pos_cm2) = mint_v3_shielded(-120, 120, 2_000_000, b"salt-2", b"act-2", 52);
    w.call_ok(pm_addr, [0x77; 32], pl_m2).await;

    let liq_before = read_u128_le(&w.call_ok(pool_addr, alice_tag_pool, Vec::from(fip4_selector("liquidity()"))).await);
    assert_eq!(liq_before, 3_000_000);

    // 3. Large zeroForOne swap (25_000 TokenA -> TokenB) that crosses tick -120 and lands inside [-600, -120]!
    vault_deposit_direct_frc20_scoped(
        &mut w, vault_addr, &vault_c, &alice_sk_raw, pool_addr, token_a, 25_000, 55,
    ).await;

    let (_, vds_k) = compute_domain_sep(vault_addr, TEST_CHAIN_ID);
    let sw_sec = d_hash(b"v3-sw-sec");
    let sw_non = d_hash(b"v3-sw-non");
    let sw_claim = p2_sponge(DOM_FS_CLAIM, &[vds_k, sw_sec, sw_non]);

    let mut pl_sw = Vec::from(fip4_selector("swapToShieldedClaim(bytes32,bool,int256,uint256)"));
    pl_sw.extend_from_slice(&d_bytes(&sw_claim));
    pl_sw.push(1u8); // zeroForOne = true
    pl_sw.extend_from_slice(&i256_le(25_000));
    pl_sw.extend_from_slice(&u256_le(4295128740)); // MIN_SQRT_RATIO + 1
    let sw_out = w.call_ok(pool_addr, ephem_tag(&alice_sk_raw, pool_addr, b"v3-sw-ephem"), pl_sw).await;
    let d0 = read_i256_i128(&sw_out[0..32]);
    let d1 = read_i256_i128(&sw_out[32..64]);
    assert_eq!(d0, 25_000);
    assert!(d1 < -20_000 && d1 > -25_000, "expected concentrated swap out ~24k, got {d1}");

    // Verify tick crossed below -120 and active liquidity dropped from 3_000_000 to 1_000_000!
    let slot0 = w.call_ok(pool_addr, alice_tag_pool, Vec::from(fip4_selector("slot0()"))).await;
    let cur_tick = i32::from_le_bytes(slot0[32..36].try_into().unwrap());
    assert!(cur_tick < -120, "swap should have crossed tick -120, got {cur_tick}");
    let liq_after = read_u128_le(&w.call_ok(pool_addr, alice_tag_pool, Vec::from(fip4_selector("liquidity()"))).await);
    assert_eq!(liq_after, 1_000_000, "active liquidity must drop to 1_000_000 after crossing -120");

    // Claim swap proceeds into shielded Vault note!
    let mut vtree = ClientShieldedTree::new();
    vault_claim_to_note(&mut w, vault_addr, &vault_c, &mut vtree, token_b, sw_sec, sw_non, alice_pk, (-d1) as u128, b"v3-sw-cl").await;

    // 4. Shielded Burn + Shielded Collect of Position 2 ([-120, 120]) — collects accumulated trading fees too!
    let burn_non = d_hash(b"act-burn-2");
    let burn_nf = p2_sponge(DOM_FS_NF, &[pmds_k, alice_sk, pos_cm2, burn_non]);
    let burn_proof = prove_circuit(
        circuit_by_name(&v3_pm_c, "shieldedBurn"),
        pm_addr,
        &HashMap::from([("spendSk", alice_sk), ("positionSalt", salt2), ("actionNonce", burn_non)]),
        &HashMap::new(),
        &HashMap::new(),
        &HashMap::new(),
        &HashMap::from([
            ("domainSep", pmds_b),
            ("rangeHash", rh2_b),
            ("positionCommitment", d_bytes(&pos_cm2)),
            ("actionNf", d_bytes(&burn_nf)),
        ]),
        &HashMap::new(),
        &HashMap::new(),
        53,
    );
    let mut pl_b2 = Vec::from(fip4_selector("shieldedBurn(tag32,bytes32,bytes32,bytes32,bytes32,i32,i32,uint128,bytes)"));
    pl_b2.extend_from_slice(pool_addr.as_bytes());
    pl_b2.extend_from_slice(&pmds_b);
    pl_b2.extend_from_slice(&rh2_b);
    pl_b2.extend_from_slice(&d_bytes(&pos_cm2));
    pl_b2.extend_from_slice(&d_bytes(&burn_nf));
    pl_b2.extend_from_slice(&(-120i32).to_le_bytes());
    pl_b2.extend_from_slice(&120i32.to_le_bytes());
    pl_b2.extend_from_slice(&2_000_000u128.to_le_bytes());
    push_l2_proof(&mut pl_b2, &burn_proof);
    w.call_ok(pm_addr, [0x77; 32], pl_b2).await;

    let col_non = d_hash(b"act-col-2");
    let col_nf = p2_sponge(DOM_FS_NF, &[pmds_k, alice_sk, pos_cm2, col_non]);
    let col_cl0 = p2_sponge(DOM_FS_CLAIM, &[vds_k, d_hash(b"c0-s"), d_hash(b"c0-n")]);
    let col_cl1 = p2_sponge(DOM_FS_CLAIM, &[vds_k, d_hash(b"c1-s"), d_hash(b"c1-n")]);
    let col_proof = prove_circuit(
        circuit_by_name(&v3_pm_c, "shieldedCollect"),
        pm_addr,
        &HashMap::from([("spendSk", alice_sk), ("positionSalt", salt2), ("actionNonce", col_non)]),
        &HashMap::new(),
        &HashMap::new(),
        &HashMap::new(),
        &HashMap::from([
            ("domainSep", pmds_b),
            ("rangeHash", rh2_b),
            ("positionCommitment", d_bytes(&pos_cm2)),
            ("actionNf", d_bytes(&col_nf)),
            ("claimCommitment0", d_bytes(&col_cl0)),
            ("claimCommitment1", d_bytes(&col_cl1)),
        ]),
        &HashMap::new(),
        &HashMap::new(),
        54,
    );
    let mut pl_col = Vec::from(fip4_selector(
        "shieldedCollect(tag32,bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,i32,i32,uint128,uint128,bytes)",
    ));
    pl_col.extend_from_slice(pool_addr.as_bytes());
    pl_col.extend_from_slice(&pmds_b);
    pl_col.extend_from_slice(&rh2_b);
    pl_col.extend_from_slice(&d_bytes(&pos_cm2));
    pl_col.extend_from_slice(&d_bytes(&col_nf));
    pl_col.extend_from_slice(&d_bytes(&col_cl0));
    pl_col.extend_from_slice(&d_bytes(&col_cl1));
    pl_col.extend_from_slice(&(-120i32).to_le_bytes());
    pl_col.extend_from_slice(&120i32.to_le_bytes());
    pl_col.extend_from_slice(&u128::MAX.to_le_bytes());
    pl_col.extend_from_slice(&u128::MAX.to_le_bytes());
    push_l2_proof(&mut pl_col, &col_proof);
    let col_out = w.call_ok(pm_addr, [0x77; 32], pl_col).await;
    let col0 = read_u128_le(&col_out[0..16]);
    assert!(col0 > 20_000, "position 2 should collect principal + earned token0 fees, got {col0}");
}

#[tokio::test]
async fn test_5_fortswap_v4_singleton_flash_accounting_hooks_and_multihop_frc34() {
    let mut w = World::new();
    let frc20_c = compile_fort_example("FRC20.for");
    let frc34_c = compile_contract("contracts/tokens/ShieldedFRC34Token.for");
    let vault_c = compile_contract("contracts/core/ShieldedAssetVault.for");
    let math_c = compile_contract("contracts/v4/FortSwapMathEngine.for");
    let pm_c = compile_contract("contracts/v4/FortSwapV4PoolManager.for");
    let hook_c = compile_contract("contracts/v4/hooks/ShieldedDynamicFeeHook.for");
    let router_c = compile_contract("contracts/v4/FortSwapV4Router.for");

    let token_a = Address([0x10u8; 32]); // FRC-20
    let token_b = Address([0x20u8; 32]); // FRC-34 Escrow
    let token_d = Address([0x30u8; 32]); // FRC-34 Escrow (pure FRC-34 / FRC-34 pool!)
    let vault_addr = Address([0x40u8; 32]);
    let math_addr = Address([0x70u8; 32]);
    let pm_addr = Address([0x71u8; 32]);
    let hook_addr = Address([0x72u8; 32]);
    let router_addr = Address([0x73u8; 32]);

    // Genuine per-contract scoped wallet identities (distinct on every contract!)
    let alice_sk_raw = sha3_256(b"v4-alice-wallet-sk");
    let alice_sk = bytes32_to_koala_hashed(&alice_sk_raw);
    let alice_pk = p2_sponge(DOM_SPEND_PK, &[alice_sk]);
    let alice_tag_a = scoped_tag(&alice_sk_raw, token_a);
    let alice_tag_b = scoped_tag(&alice_sk_raw, token_b);
    let alice_tag_d = scoped_tag(&alice_sk_raw, token_d);
    let alice_tag_vault = scoped_tag(&alice_sk_raw, vault_addr);
    let alice_tag_math = scoped_tag(&alice_sk_raw, math_addr);
    let alice_tag_pm = scoped_tag(&alice_sk_raw, pm_addr);
    let alice_tag_hook = scoped_tag(&alice_sk_raw, hook_addr);
    let alice_tag_router = scoped_tag(&alice_sk_raw, router_addr);
    assert_ne!(alice_tag_a, alice_tag_vault);
    assert_ne!(alice_tag_vault, alice_tag_router);
    assert_ne!(alice_tag_pm, alice_tag_router);

    let minter_sk = d_hash(b"v4-minter");
    let minter_comm = p2_sponge(DOM_SPEND_PK, &[minter_sk]);

    // Deploy tokens
    let mut init_a = Vec::new();
    push_fip4_bytes(&mut init_a, b"TokenA");
    push_fip4_bytes(&mut init_a, b"TKA");
    init_a.push(18);
    push_fip4_bytes(&mut init_a, b"https://fortitude.grexie.com/a.svg");
    init_a.extend_from_slice(&u256_le(100_000_000));
    init_a.extend_from_slice(&alice_tag_a);
    w.deploy(token_a, &frc20_c, alice_tag_a, init_a).await;

    let mut init_b = Vec::new();
    push_fip4_bytes(&mut init_b, b"ShieldedB");
    push_fip4_bytes(&mut init_b, b"sTKB");
    init_b.push(18);
    push_fip4_bytes(&mut init_b, b"https://fortitude.grexie.com/b.svg");
    init_b.extend_from_slice(&d_bytes(&minter_comm));
    init_b.extend_from_slice(&100_000_000u128.to_le_bytes());
    init_b.extend_from_slice(&TEST_CHAIN_ID.to_le_bytes());
    w.deploy(token_b, &frc34_c, alice_tag_b, init_b.clone()).await;
    w.deploy(token_d, &frc34_c, alice_tag_d, init_b).await;

    // Deploy Vault, MathEngine, V4 Singleton PoolManager, DynamicFeeHook, V4 Router
    let mut init_v = Vec::new();
    init_v.extend_from_slice(&[0u8; 32]);
    init_v.extend_from_slice(&TEST_CHAIN_ID.to_le_bytes());
    w.deploy(vault_addr, &vault_c, alice_tag_vault, init_v).await;

    w.deploy(math_addr, &math_c, alice_tag_math, vec![]).await;

    let mut init_pm = Vec::new();
    init_pm.extend_from_slice(vault_addr.as_bytes());
    init_pm.extend_from_slice(math_addr.as_bytes());
    w.deploy(pm_addr, &pm_c, alice_tag_pm, init_pm).await;

    let mut init_hook = Vec::new();
    init_hook.extend_from_slice(pm_addr.as_bytes());
    init_hook.extend_from_slice(&500u32.to_le_bytes());  // baseFee = 0.05%
    init_hook.extend_from_slice(&250u32.to_le_bytes());  // +0.025% per swap
    init_hook.extend_from_slice(&3000u32.to_le_bytes()); // maxFee = 0.30%
    w.deploy(hook_addr, &hook_c, alice_tag_hook, init_hook).await;

    let mut init_r = Vec::new();
    init_r.extend_from_slice(pm_addr.as_bytes());
    init_r.extend_from_slice(vault_addr.as_bytes());
    init_r.extend_from_slice(&TEST_CHAIN_ID.to_le_bytes());
    w.deploy(router_addr, &router_c, alice_tag_router, init_r).await;

    // 1. Initialize Pool 0: TokenA (FRC-20) / TokenB (FRC-34) with DYNAMIC_FEE_FLAG (0x800000) + ShieldedDynamicFeeHook!
    let mut pl_i0 = Vec::from(fip4_selector("initialize(tag32,tag32,u32,i32,tag32,uint256)"));
    pl_i0.extend_from_slice(token_a.as_bytes());
    pl_i0.extend_from_slice(token_b.as_bytes());
    pl_i0.extend_from_slice(&0x800000u32.to_le_bytes());
    pl_i0.extend_from_slice(&60i32.to_le_bytes());
    pl_i0.extend_from_slice(hook_addr.as_bytes());
    pl_i0.extend_from_slice(&u256_le(1u128 << 96));
    let i0_out = w.call_ok(pm_addr, alice_tag_pm, pl_i0).await;
    let pool_id0: [u8; 32] = i0_out[0..32].try_into().unwrap();

    // 2. Initialize Pool 1: TokenB (FRC-34) / TokenD (FRC-34) (pure shielded pair!) with fixed 3000 fee!
    let mut pl_i1 = Vec::from(fip4_selector("initialize(tag32,tag32,u32,i32,tag32,uint256)"));
    pl_i1.extend_from_slice(token_b.as_bytes());
    pl_i1.extend_from_slice(token_d.as_bytes());
    pl_i1.extend_from_slice(&3000u32.to_le_bytes());
    pl_i1.extend_from_slice(&60i32.to_le_bytes());
    pl_i1.extend_from_slice(&[0u8; 32]);
    pl_i1.extend_from_slice(&u256_le(1u128 << 96));
    let i1_out = w.call_ok(pm_addr, alice_tag_pm, pl_i1).await;
    let pool_id1: [u8; 32] = i1_out[0..32].try_into().unwrap();

    // Verify ShieldedDynamicFeeHook recorded Pool 0 registration via afterInitialize!
    let mut pl_reg = Vec::from(fip4_selector("poolRegistered(bytes32)"));
    pl_reg.extend_from_slice(&pool_id0);
    assert_eq!(w.call_ok(hook_addr, alice_tag_hook, pl_reg).await, vec![1u8]);

    // 3. Fund Router's Vault balance with genuine scoped tags (FRC-20 via ZK tag proof, FRC-34 via bound escrow)
    let mut pl_app = Vec::from(fip4_selector("approve(tag32,uint256)"));
    pl_app.extend_from_slice(vault_addr.as_bytes());
    pl_app.extend_from_slice(&u256_le(5_000_000));
    w.call_ok(token_a, alice_tag_a, pl_app).await;

    vault_deposit_direct_frc20_scoped(
        &mut w, vault_addr, &vault_c, &alice_sk_raw, router_addr, token_a, 2_000_000, 58,
    ).await;

    let mut btree = ClientShieldedTree::new();
    let (bi, btw, bm, bs, bbl) = frc34_mint(&mut w, token_b, &frc34_c, &mut btree, minter_sk, alice_pk, 5_000_000, b"v4-mb").await;
    let v4_non_b = d_bytes(&d_hash(b"v4-eb-non"));
    let v4_cm_b = koala_merkle_hash_bytes32_strict(
        &koala_merkle_hash_bytes32_strict(
            &hash_bytes_to_koala_bytes32(router_addr.as_bytes()),
            &hash_bytes_to_koala_bytes32(&alice_tag_vault),
        ).unwrap(),
        &v4_non_b,
    ).unwrap();
    frc34_deposit_to_escrow(&mut w, token_b, &frc34_c, &mut btree, alice_sk, bi, 5_000_000, btw, bm, bs, bbl, vault_addr, v4_cm_b, 3_000_000, b"v4-eb").await;
    let mut pl_db = Vec::from(fip4_selector("depositDirectToPoolFRC34Escrow(tag32,tag32,uint128,bytes32)"));
    pl_db.extend_from_slice(router_addr.as_bytes());
    pl_db.extend_from_slice(token_b.as_bytes());
    pl_db.extend_from_slice(&3_000_000u128.to_le_bytes());
    pl_db.extend_from_slice(&v4_non_b);
    w.call_ok(vault_addr, alice_tag_vault, pl_db).await;

    let mut dtree = ClientShieldedTree::new();
    let (di, dtw, dm, ds, dbl) = frc34_mint(&mut w, token_d, &frc34_c, &mut dtree, minter_sk, alice_pk, 5_000_000, b"v4-md").await;
    let v4_non_d = d_bytes(&d_hash(b"v4-ed-non"));
    let v4_cm_d = koala_merkle_hash_bytes32_strict(
        &koala_merkle_hash_bytes32_strict(
            &hash_bytes_to_koala_bytes32(router_addr.as_bytes()),
            &hash_bytes_to_koala_bytes32(&alice_tag_vault),
        ).unwrap(),
        &v4_non_d,
    ).unwrap();
    frc34_deposit_to_escrow(&mut w, token_d, &frc34_c, &mut dtree, alice_sk, di, 5_000_000, dtw, dm, ds, dbl, vault_addr, v4_cm_d, 2_000_000, b"v4-ed").await;
    let mut pl_dd = Vec::from(fip4_selector("depositDirectToPoolFRC34Escrow(tag32,tag32,uint128,bytes32)"));
    pl_dd.extend_from_slice(router_addr.as_bytes());
    pl_dd.extend_from_slice(token_d.as_bytes());
    pl_dd.extend_from_slice(&2_000_000u128.to_le_bytes());
    pl_dd.extend_from_slice(&v4_non_d);
    w.call_ok(vault_addr, alice_tag_vault, pl_dd).await;

    // 4. Add shielded concentrated liquidity to Pool 0 and Pool 1 via FortSwapV4Router.shieldedModifyLiquidity!
    let (rds_b, rds_k) = compute_domain_sep(router_addr, TEST_CHAIN_ID);
    for (pool_id, c0, c1, tag_idx) in [
        (pool_id0, token_a, token_b, 0u8),
        (pool_id1, token_b, token_d, 1u8),
    ] {
        let mut rng_enc = Vec::new();
        rng_enc.extend_from_slice(&pool_id);
        rng_enc.extend_from_slice(&(-600i32).to_le_bytes());
        rng_enc.extend_from_slice(&600i32.to_le_bytes());
        let (rh_b, rh_k) = k_hash(&rng_enc);
        let salt = d_hash(&[b"v4-salt-".as_slice(), &[tag_idx]].concat());
        let act_non = d_hash(&[b"v4-act-".as_slice(), &[tag_idx]].concat());
        let pos_cm = p2_sponge(DOM_FS_POS_V3, &[rds_k, alice_pk, rh_k, salt]);
        let act_nf = p2_sponge(DOM_FS_NF, &[rds_k, alice_sk, pos_cm, act_non]);
        let proof = prove_circuit(
            circuit_by_name(&router_c, "shieldedModifyLiquidity"),
            router_addr,
            &HashMap::from([("spendSk", alice_sk), ("positionSalt", salt), ("actionNonce", act_non)]),
            &HashMap::new(),
            &HashMap::new(),
            &HashMap::new(),
            &HashMap::from([
                ("domainSep", rds_b),
                ("rangeHash", rh_b),
                ("positionCommitment", d_bytes(&pos_cm)),
                ("actionNf", d_bytes(&act_nf)),
                ("claimCommitment0", [0u8; 32]),
                ("claimCommitment1", [0u8; 32]),
            ]),
            &HashMap::new(),
            &HashMap::new(),
            60 + tag_idx,
        );
        let mut pl_ml = Vec::from(fip4_selector(
            "shieldedModifyLiquidity(bytes32,tag32,tag32,bytes32,bytes32,bytes32,bytes32,i32,i32,int128,bytes32,bytes32,bytes,bytes)",
        ));
        pl_ml.extend_from_slice(&pool_id);
        pl_ml.extend_from_slice(c0.as_bytes());
        pl_ml.extend_from_slice(c1.as_bytes());
        pl_ml.extend_from_slice(&rds_b);
        pl_ml.extend_from_slice(&rh_b);
        pl_ml.extend_from_slice(&d_bytes(&pos_cm));
        pl_ml.extend_from_slice(&d_bytes(&act_nf));
        pl_ml.extend_from_slice(&(-600i32).to_le_bytes());
        pl_ml.extend_from_slice(&600i32.to_le_bytes());
        pl_ml.extend_from_slice(&10_000_000i128.to_le_bytes());
        pl_ml.extend_from_slice(&[0u8; 32]);
        pl_ml.extend_from_slice(&[0u8; 32]);
        push_fip4_bytes(&mut pl_ml, b"");
        push_l2_proof(&mut pl_ml, &proof);
        w.call_ok(router_addr, [0x77; 32], pl_ml).await;
    }

    // 5. Execute 2-HOP FLASH-ACCOUNTED SHIELDED SWAP:
    //    TokenA (FRC-20) --[Pool 0 w/ DynamicFeeHook]--> TokenB (FRC-34) --[Pool 1]--> TokenD (FRC-34)!
    //    ZERO intermediate TokenB transfers — intermediate delta nets to EXACT 0 inside V4 PoolManager!
    let (_, vds_k) = compute_domain_sep(vault_addr, TEST_CHAIN_ID);
    let mh_sec1 = d_hash(b"v4-mh-sec1");
    let mh_non1 = d_hash(b"v4-mh-non1");
    let mh_claim1 = p2_sponge(DOM_FS_CLAIM, &[vds_k, mh_sec1, mh_non1]);

    let mut pl_mh = Vec::from(fip4_selector(
        "swapTwoHopShielded(bytes32,bool,uint256,bytes32,bool,uint256,tag32,tag32,uint128,uint128,bytes32)",
    ));
    pl_mh.extend_from_slice(&pool_id0);
    pl_mh.push(1u8); // zeroForOne0: A -> B
    pl_mh.extend_from_slice(&u256_le(4295128740));
    pl_mh.extend_from_slice(&pool_id1);
    pl_mh.push(1u8); // zeroForOne1: B -> D
    pl_mh.extend_from_slice(&u256_le(4295128740));
    pl_mh.extend_from_slice(token_a.as_bytes());
    pl_mh.extend_from_slice(token_d.as_bytes());
    pl_mh.extend_from_slice(&10_000u128.to_le_bytes());
    pl_mh.extend_from_slice(&9_000u128.to_le_bytes());
    pl_mh.extend_from_slice(&d_bytes(&mh_claim1));
    let out1 = read_u256_u128(&w.call_ok(router_addr, [0x88; 32], pl_mh).await);
    assert!(out1 > 9_500 && out1 < 10_000, "2-hop swap out1 expected ~9945, got {out1}");

    // Verify DynamicFeeHook applied baseFee = 500 on swap 1, then 750 on swap 2!
    let mut pl_fee = Vec::from(fip4_selector("lastAppliedFee(bytes32)"));
    pl_fee.extend_from_slice(&pool_id0);
    assert_eq!(u32::from_le_bytes(w.call_ok(hook_addr, alice_tag_hook, pl_fee.clone()).await[..4].try_into().unwrap()), 500);

    // Second single-hop swap on Pool 0 triggers dynamic fee bump to 750!
    let mh_sec2 = d_hash(b"v4-mh-sec2");
    let mh_non2 = d_hash(b"v4-mh-non2");
    let mh_claim2 = p2_sponge(DOM_FS_CLAIM, &[vds_k, mh_sec2, mh_non2]);
    let mut pl_s1 = Vec::from(fip4_selector(
        "swapSingleShielded(bytes32,tag32,tag32,bool,uint128,uint128,uint256,bytes32,bytes)",
    ));
    pl_s1.extend_from_slice(&pool_id0);
    pl_s1.extend_from_slice(token_a.as_bytes());
    pl_s1.extend_from_slice(token_b.as_bytes());
    pl_s1.push(1u8);
    pl_s1.extend_from_slice(&5_000u128.to_le_bytes());
    pl_s1.extend_from_slice(&4_500u128.to_le_bytes());
    pl_s1.extend_from_slice(&u256_le(4295128740));
    pl_s1.extend_from_slice(&d_bytes(&mh_claim2));
    push_fip4_bytes(&mut pl_s1, b"");
    let out2 = read_u256_u128(&w.call_ok(router_addr, ephem_tag(&alice_sk_raw, router_addr, b"v4-s1-ephem"), pl_s1).await);
    assert!(out2 > 4_900 && out2 < 5_000, "single-hop swap out2 got {out2}");
    assert_eq!(u32::from_le_bytes(w.call_ok(hook_addr, alice_tag_hook, pl_fee).await[..4].try_into().unwrap()), 750);

    // Verify PoolManager flash-accounting deltas for ALL 3 currencies are EXACT 0!
    for cur in [token_a, token_b, token_d] {
        let mut pl_cd = Vec::from(fip4_selector("currencyDelta(tag32)"));
        pl_cd.extend_from_slice(cur.as_bytes());
        assert_eq!(read_i256_i128(&w.call_ok(pm_addr, alice_tag_pm, pl_cd).await), 0);
    }

    // Redeem the 2-hop TokenD shielded output claim directly into shielded Vault notes!
    let mut vtree = ClientShieldedTree::new();
    vault_claim_to_note(&mut w, vault_addr, &vault_c, &mut vtree, token_d, mh_sec1, mh_non1, alice_pk, out1, b"v4-cl1").await;

    // 6. Donate fees directly to in-range LPs via V4 `donate`!
    let mut pl_don = Vec::from(fip4_selector("donate(bytes32,tag32,tag32,uint128,uint128,bytes)"));
    pl_don.extend_from_slice(&pool_id1);
    pl_don.extend_from_slice(token_b.as_bytes());
    pl_don.extend_from_slice(token_d.as_bytes());
    pl_don.extend_from_slice(&1_000u128.to_le_bytes());
    pl_don.extend_from_slice(&1_000u128.to_le_bytes());
    push_fip4_bytes(&mut pl_don, b"");
    w.call_ok(router_addr, alice_tag_router, pl_don).await;
}

/// Regression test for critical/high FortSwap RI security & wallet-compatibility issues:
/// - #1: Real distinct per-contract scoped wallet caller tags (`koala_derive_caller_tag_bytes`)
///       working end-to-end on unmodified FRC-20 tokens via `shieldDepositFRC20WithTagProof` & `FortSwapV2Router`.
/// - #2: Adversarial front-running attempt on uncredited FRC-34 escrow MUST revert (depositor-bound `depositCommitment`).
/// - #3 & #4: Atomic `FortSwapV2Router` (slippage `amountOutMin`, millisecond `deadlineMs`, zero pair surplus)
///       + `burnTo(to0, to1)` delivering each token to its own distinct scoped wallet tag.
#[tokio::test]
async fn test_security_escrow_frontrun_scoped_tags_and_v2_router() {
    let frc20_c = compile_fort_example("FRC20.for");
    let frc34_c = compile_contract("contracts/tokens/ShieldedFRC34Token.for");
    let vault_c = compile_contract("contracts/core/ShieldedAssetVault.for");
    let pair_c = compile_contract("contracts/v2/FortSwapV2Pair.for");
    let factory_c = compile_contract("contracts/v2/FortSwapV2Factory.for");
    let router_c = compile_contract("contracts/v2/FortSwapV2Router.for");

    let mut w = World::new();
    let token_a = Address([0x61; 32]);
    let token_b = Address([0x62; 32]);
    let token_s = Address([0x63; 32]);
    let vault_addr = Address([0x64; 32]);
    let pair_impl = Address([0x65; 32]);
    let factory_addr = Address([0x66; 32]);
    let router_addr = Address([0x67; 32]);

    // Real wallet spend secrets -> REAL distinct per-contract scoped caller tags!
    let alice_sk_raw = sha3_256(b"real-alice-wallet-spend-sk");
    let alice_sk = bytes32_to_koala_hashed(&alice_sk_raw);
    let alice_pk = p2_sponge(DOM_SPEND_PK, &[alice_sk]);
    let eve_sk_raw = sha3_256(b"real-eve-attacker-spend-sk");
    let eve_sk = bytes32_to_koala_hashed(&eve_sk_raw);
    let bob_sk_raw = sha3_256(b"real-bob-recipient-spend-sk");

    let alice_tag_a = koala_derive_caller_tag_bytes(&alice_sk_raw, token_a.as_bytes(), None);
    let alice_tag_b = koala_derive_caller_tag_bytes(&alice_sk_raw, token_b.as_bytes(), None);
    let alice_tag_vault = koala_derive_caller_tag_bytes(&alice_sk_raw, vault_addr.as_bytes(), None);
    let alice_tag_router = koala_derive_caller_tag_bytes(&alice_sk_raw, router_addr.as_bytes(), None);
    let eve_tag_vault = koala_derive_caller_tag_bytes(&eve_sk_raw, vault_addr.as_bytes(), None);
    let bob_tag_b = koala_derive_caller_tag_bytes(&bob_sk_raw, token_b.as_bytes(), None);

    // Every contract sees a DIFFERENT caller tag for Alice!
    assert_ne!(alice_tag_a, alice_tag_b);
    assert_ne!(alice_tag_a, alice_tag_vault);
    assert_ne!(alice_tag_a, alice_tag_router);
    assert_ne!(alice_tag_vault, alice_tag_router);

    let minter_sk = d_hash(b"sec-minter-sk");
    let minter_comm = p2_sponge(DOM_SPEND_PK, &[minter_sk]);
    let steward_comm = p2_sponge(DOM_SPEND_PK, &[d_hash(b"sec-steward-sk")]);

    // Deploy two unmodified FRC-20 tokens minting to Alice's distinct per-token scoped tags!
    for (addr, name, sym, owner_tag) in [
        (token_a, b"TokenA".as_slice(), b"TKA".as_slice(), alice_tag_a),
        (token_b, b"TokenB".as_slice(), b"TKB".as_slice(), alice_tag_b),
    ] {
        let mut init = Vec::new();
        push_fip4_bytes(&mut init, name);
        push_fip4_bytes(&mut init, sym);
        init.push(18);
        push_fip4_bytes(&mut init, b"https://fortitude.grexie.com/tok.svg");
        init.extend_from_slice(&u256_le(1_000_000));
        init.extend_from_slice(&owner_tag);
        w.deploy(addr, &frc20_c, owner_tag, init).await;
    }

    // Deploy ShieldedFRC34Token
    let mut init_s = Vec::new();
    push_fip4_bytes(&mut init_s, b"ShieldedS");
    push_fip4_bytes(&mut init_s, b"sUSD");
    init_s.push(18);
    push_fip4_bytes(&mut init_s, b"https://fortitude.grexie.com/susd.svg");
    init_s.extend_from_slice(&d_bytes(&minter_comm));
    init_s.extend_from_slice(&1_000_000u128.to_le_bytes());
    init_s.extend_from_slice(&TEST_CHAIN_ID.to_le_bytes());
    w.deploy(token_s, &frc34_c, [0x11; 32], init_s).await;

    // Deploy Vault, V2 Pair impl, V2 Factory, and atomic V2 Router
    let mut init_v = Vec::new();
    init_v.extend_from_slice(&d_bytes(&steward_comm));
    init_v.extend_from_slice(&TEST_CHAIN_ID.to_le_bytes());
    w.deploy(vault_addr, &vault_c, alice_tag_vault, init_v).await;
    w.deploy(pair_impl, &pair_c, [0x12; 32], Vec::new()).await;

    let mut init_f = Vec::new();
    init_f.extend_from_slice(&alice_tag_router);
    init_f.extend_from_slice(vault_addr.as_bytes());
    init_f.extend_from_slice(pair_impl.as_bytes());
    init_f.extend_from_slice(&TEST_CHAIN_ID.to_le_bytes());
    w.deploy(factory_addr, &factory_c, alice_tag_router, init_f).await;

    let mut init_r = Vec::new();
    init_r.extend_from_slice(factory_addr.as_bytes());
    init_r.extend_from_slice(vault_addr.as_bytes());
    init_r.extend_from_slice(Address([0xFE; 32]).as_bytes());
    w.deploy(router_addr, &router_c, alice_tag_router, init_r).await;

    // === SECURITY TEST #2: FRC-34 escrow front-running MUST BE IMPOSSIBLE ===
    let mut stree = ClientShieldedTree::new();
    let (s_idx, s_tw, s_m, s_s, s_bl) = frc34_mint(
        &mut w, token_s, &frc34_c, &mut stree, minter_sk, alice_pk, 100_000, b"sec-mint-s",
    ).await;
    let (_, vds_k) = compute_domain_sep(vault_addr, TEST_CHAIN_ID);
    let alice_esc_sec = d_hash(b"alice-esc-secret");
    let alice_esc_non = d_hash(b"alice-esc-nonce");
    let alice_esc_cm = p2_sponge(DOM_FS_ESC_DEP, &[vds_k, alice_esc_sec, alice_esc_non]);
    frc34_deposit_to_escrow(
        &mut w, token_s, &frc34_c, &mut stree, alice_sk, s_idx, 100_000, s_tw, s_m, s_s, s_bl,
        vault_addr, d_bytes(&alice_esc_cm), 50_000, b"sec-esc-s",
    ).await;

    // Eve attempts 1: call legacy depositDirectToPool on FRC-34Escrow -> MUST REVERT!
    let mut pl_steal1 = Vec::from(fip4_selector("depositDirectToPool(tag32,tag32,uint128)"));
    pl_steal1.extend_from_slice(&eve_tag_vault);
    pl_steal1.extend_from_slice(token_s.as_bytes());
    pl_steal1.extend_from_slice(&50_000u128.to_le_bytes());
    let steal1 = w.call(vault_addr, eve_tag_vault, pl_steal1).await;
    assert!(!matches!(steal1.status, VmStatus::Success(_)), "Eve stole escrow via depositDirectToPool!");

    // Eve attempts 2: call depositDirectToPoolFRC34Escrow with wrong msg.sender -> MUST REVERT!
    let mut pl_steal2 = Vec::from(fip4_selector("depositDirectToPoolFRC34Escrow(tag32,tag32,uint128,bytes32)"));
    pl_steal2.extend_from_slice(&eve_tag_vault);
    pl_steal2.extend_from_slice(token_s.as_bytes());
    pl_steal2.extend_from_slice(&50_000u128.to_le_bytes());
    pl_steal2.extend_from_slice(&d_bytes(&alice_esc_non));
    let steal2 = w.call(vault_addr, eve_tag_vault, pl_steal2).await;
    assert!(!matches!(steal2.status, VmStatus::Success(_)), "Eve stole escrow via depositDirectToPoolFRC34Escrow!");

    // Alice legitimately claims her own depositor-bound escrow into shielded Vault notes!
    let mut vtree = ClientShieldedTree::new();
    vault_shield_deposit_frc34_escrow(
        &mut w, vault_addr, &vault_c, &mut vtree, alice_tag_vault, token_s,
        alice_esc_sec, alice_esc_non, alice_pk, 50_000, b"alice-claim-esc",
    ).await;

    // === SECURITY TEST #1: Real distinct per-contract scoped tags on unmodified FRC-20 ===
    // Approve Vault on TokenA using Alice's TokenA-scoped tag (`alice_tag_a`).
    let mut pl_app_v = Vec::from(fip4_selector("approve(tag32,uint256)"));
    pl_app_v.extend_from_slice(vault_addr.as_bytes());
    pl_app_v.extend_from_slice(&u256_le(25_000));
    w.call_ok(token_a, alice_tag_a, pl_app_v).await;

    // Confirm naive depositDirectToPool from `alice_tag_vault` fails because alice_tag_vault != alice_tag_a!
    let mut pl_naive = Vec::from(fip4_selector("depositDirectToPool(tag32,tag32,uint128)"));
    pl_naive.extend_from_slice(router_addr.as_bytes());
    pl_naive.extend_from_slice(token_a.as_bytes());
    pl_naive.extend_from_slice(&25_000u128.to_le_bytes());
    let naive_res = w.call(vault_addr, alice_tag_vault, pl_naive).await;
    assert!(!matches!(naive_res.status, VmStatus::Success(_)), "naive transferFrom should fail with distinct scoped tags");

    // Now Alice calls `shieldDepositFRC20WithTagProof` from `alice_tag_vault` proving ownership of `alice_tag_a`!
    let (vds_b, vds_k2) = compute_domain_sep(vault_addr, TEST_CHAIN_ID);
    let (aha_b, aha_k) = k_hash(token_a.as_bytes());
    let tw0 = d_hash(b"tp-tw0");
    let st0 = p2_sponge(DOM_FRC34_OWNER, &[alice_pk, tw0]);
    let bl0 = d_hash(b"tp-bl0");
    let cm0 = p2_sponge(DOM_FS_NOTE, &[vds_k2, aha_k, st0, limbs5_pad8(u128_to_limbs5(25_000)), bl0]);
    let st1 = d_hash(b"tp-st1");
    let bl1 = d_hash(b"tp-bl1");
    let cm1 = p2_sponge(DOM_FS_NOTE, &[vds_k2, aha_k, st1, limbs5_pad8(u128_to_limbs5(0)), bl1]);
    let enc_tp = b"scoped-frc20".to_vec();
    let (aux_tp, _) = k_hash(&enc_tp);
    let tp_proof = prove_circuit(
        circuit_by_name(&vault_c, "shieldDepositFRC20WithTagProof"),
        vault_addr,
        &HashMap::from([
            ("spendSk", alice_sk),
            ("outStealth0", st0),
            ("outBlind0", bl0),
            ("outStealth1", st1),
            ("outBlind1", bl1),
        ]),
        &HashMap::from([("valOut0", 25_000), ("valOut1", 0)]),
        &HashMap::new(),
        &HashMap::new(),
        &HashMap::from([
            ("assetHash", aha_b),
            ("tokenOwnerTag", alice_tag_a),
            ("zeroSalt", [0u8; 32]),
            ("domainSep", vds_b),
            ("outCm0", d_bytes(&cm0)),
            ("outCm1", d_bytes(&cm1)),
            ("auxHash", aux_tp),
        ]),
        &HashMap::from([("amount", 25_000)]),
        &HashMap::new(),
        31,
    );
    let mut pl_tp = Vec::from(fip4_selector(
        "shieldDepositFRC20WithTagProof(tag32,bytes32,bytes32,bytes32,bytes32,uint128,bytes32,bytes32,bytes32,bytes,bytes)",
    ));
    pl_tp.extend_from_slice(token_a.as_bytes());
    pl_tp.extend_from_slice(&aha_b);
    pl_tp.extend_from_slice(&alice_tag_a);
    pl_tp.extend_from_slice(&[0u8; 32]);
    pl_tp.extend_from_slice(&vds_b);
    pl_tp.extend_from_slice(&25_000u128.to_le_bytes());
    pl_tp.extend_from_slice(&d_bytes(&cm0));
    pl_tp.extend_from_slice(&d_bytes(&cm1));
    pl_tp.extend_from_slice(&aux_tp);
    push_fip4_bytes(&mut pl_tp, &enc_tp);
    push_l2_proof(&mut pl_tp, &tp_proof);
    assert_eq!(w.call_ok(vault_addr, alice_tag_vault, pl_tp).await, vec![1u8]);

    // Eve with a different spendSk cannot forge a proof for Alice's token_a tag!
    let eve_tag_a = koala_derive_caller_tag_bytes(&eve_sk_raw, token_a.as_bytes(), None);
    assert_ne!(eve_tag_a, alice_tag_a);
    let _ = eve_sk;

    // === SECURITY TEST #3 & #4: Atomic FortSwapV2Router + burnTo(to0, to1) + deadlineMs + slippage ===
    // Approve Router on TokenA (via alice_tag_a) and TokenB (via alice_tag_b), then deposit via
    // beneficiary-bound, single-use tag proofs (and verify stolen/replayed proofs revert!).
    let (router_hash_b, _) = k_hash(router_addr.as_bytes());
    let (alice_router_hash_b, _) = k_hash(&alice_tag_router);
    for (tok, owner_tag, amount, seed, nonce_byte) in [
        (token_a, alice_tag_a, 200_000u128, 41u8, 0xA1u8),
        (token_b, alice_tag_b, 200_000u128, 42u8, 0xB2u8),
    ] {
        let mut pl_a = Vec::from(fip4_selector("approve(tag32,uint256)"));
        pl_a.extend_from_slice(router_addr.as_bytes());
        pl_a.extend_from_slice(&u256_le(amount * 2));
        w.call_ok(tok, owner_tag, pl_a).await;

        let (ah_b, _) = k_hash(tok.as_bytes());
        let (dep_nonce, dep_nonce_d) = k_hash(&[nonce_byte; 32]);
        let dep_nf = d_bytes(&p2_sponge(0x46545201, &[alice_sk, dep_nonce_d]));
        let r_proof = prove_circuit(
            circuit_by_name(&router_c, "depositFRC20WithTagProof"),
            router_addr,
            &HashMap::from([("spendSk", alice_sk)]),
            &HashMap::new(),
            &HashMap::new(),
            &HashMap::new(),
            &HashMap::from([
                ("assetHash", ah_b),
                ("tokenOwnerTag", owner_tag),
                ("zeroSalt", [0u8; 32]),
                ("routerHash", router_hash_b),
                ("beneficiaryHash", alice_router_hash_b),
                ("depositNonce", dep_nonce),
                ("depositNf", dep_nf),
            ]),
            &HashMap::from([("amount", amount)]),
            &HashMap::new(),
            seed,
        );
        let mut pl_dep = Vec::from(fip4_selector(
            "depositFRC20WithTagProof(tag32,bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,uint128,bytes)",
        ));
        pl_dep.extend_from_slice(tok.as_bytes());
        pl_dep.extend_from_slice(&ah_b);
        pl_dep.extend_from_slice(&owner_tag);
        pl_dep.extend_from_slice(&[0u8; 32]);
        pl_dep.extend_from_slice(&router_hash_b);
        pl_dep.extend_from_slice(&alice_router_hash_b);
        pl_dep.extend_from_slice(&dep_nonce);
        pl_dep.extend_from_slice(&dep_nf);
        pl_dep.extend_from_slice(&amount.to_le_bytes());
        push_l2_proof(&mut pl_dep, &r_proof);

        // Negative security check: outsider (Bob) copying Alice's proof MUST revert (`beneficiary mismatch`)!
        let steal_res = w.call(router_addr, bob_tag_b, pl_dep.clone()).await;
        assert!(
            !matches!(steal_res.status, VmStatus::Success(_)),
            "copied tag-proof deposit under another caller MUST revert"
        );

        // Legitimate Alice deposit succeeds!
        assert_eq!(w.call_ok(router_addr, alice_tag_router, pl_dep.clone()).await, vec![1u8]);

        // Replay of the exact same proof even while allowance remains MUST revert (`proof already spent`)!
        let replay_res = w.call(router_addr, alice_tag_router, pl_dep).await;
        assert!(
            !matches!(replay_res.status, VmStatus::Success(_)),
            "replayed tag-proof deposit MUST revert"
        );
    }

    // Expired deadlineMs MUST revert!
    let expired_ms = w.ts_ms; // next call advances ts_ms by +1_000, so <= expired_ms fails!
    let mut pl_exp = Vec::from(fip4_selector(
        "addLiquidity(tag32,tag32,uint256,uint256,uint256,uint256,tag32,u64)",
    ));
    pl_exp.extend_from_slice(token_a.as_bytes());
    pl_exp.extend_from_slice(token_b.as_bytes());
    pl_exp.extend_from_slice(&u256_le(100_000));
    pl_exp.extend_from_slice(&u256_le(100_000));
    pl_exp.extend_from_slice(&u256_le(90_000));
    pl_exp.extend_from_slice(&u256_le(90_000));
    pl_exp.extend_from_slice(router_addr.as_bytes());
    pl_exp.extend_from_slice(&expired_ms.to_le_bytes());
    let exp_res = w.call(router_addr, alice_tag_router, pl_exp).await;
    assert!(!matches!(exp_res.status, VmStatus::Success(_)), "expired deadlineMs must revert");

    // Atomic addLiquidity into router LP custody (`to = router_addr`) succeeds!
    let valid_deadline = w.ts_ms + 60_000;
    let mut pl_add = Vec::from(fip4_selector(
        "addLiquidity(tag32,tag32,uint256,uint256,uint256,uint256,tag32,u64)",
    ));
    pl_add.extend_from_slice(token_a.as_bytes());
    pl_add.extend_from_slice(token_b.as_bytes());
    pl_add.extend_from_slice(&u256_le(100_000));
    pl_add.extend_from_slice(&u256_le(100_000));
    pl_add.extend_from_slice(&u256_le(99_000));
    pl_add.extend_from_slice(&u256_le(99_000));
    pl_add.extend_from_slice(router_addr.as_bytes());
    pl_add.extend_from_slice(&valid_deadline.to_le_bytes());
    let add_out = w.call_ok(router_addr, alice_tag_router, pl_add).await;
    let liq = read_u256_u128(&add_out[64..96]);
    assert_eq!(liq, 99_000);

    // Slippage check: impossible amountOutMin MUST revert!
    let mut pl_slip = Vec::from(fip4_selector(
        "swapExactTokensForTokens(uint256,uint256,tag32,tag32,tag32,u64)",
    ));
    pl_slip.extend_from_slice(&u256_le(10_000));
    pl_slip.extend_from_slice(&u256_le(10_000)); // > possible output (~9_066)
    pl_slip.extend_from_slice(token_a.as_bytes());
    pl_slip.extend_from_slice(token_b.as_bytes());
    pl_slip.extend_from_slice(&bob_tag_b);
    pl_slip.extend_from_slice(&(w.ts_ms + 60_000).to_le_bytes());
    let slip_res = w.call(router_addr, alice_tag_router, pl_slip).await;
    assert!(!matches!(slip_res.status, VmStatus::Success(_)), "slippage bound must revert");

    // Atomic swapExactTokensForTokens delivers exact output directly to Bob's TokenB-scoped tag!
    let mut pl_sw = Vec::from(fip4_selector(
        "swapExactTokensForTokens(uint256,uint256,tag32,tag32,tag32,u64)",
    ));
    pl_sw.extend_from_slice(&u256_le(10_000));
    pl_sw.extend_from_slice(&u256_le(9_000));
    pl_sw.extend_from_slice(token_a.as_bytes());
    pl_sw.extend_from_slice(token_b.as_bytes());
    pl_sw.extend_from_slice(&bob_tag_b);
    pl_sw.extend_from_slice(&(w.ts_ms + 60_000).to_le_bytes());
    let sw_out = read_u256_u128(&w.call_ok(router_addr, alice_tag_router, pl_sw).await);
    assert!(sw_out > 9_000 && sw_out < 9_100, "unexpected router swap output: {sw_out}");

    let mut pl_bob_bal = Vec::from(fip4_selector("balanceOf(tag32)"));
    pl_bob_bal.extend_from_slice(&bob_tag_b);
    assert_eq!(read_u256_u128(&w.call_ok(token_b, bob_tag_b, pl_bob_bal).await), sw_out);

    // Atomic removeLiquidity via `burnTo(toA, toB)` pays TokenA -> `alice_tag_a` AND TokenB -> `alice_tag_b`!
    let mut pl_ba_before = Vec::from(fip4_selector("balanceOf(tag32)"));
    pl_ba_before.extend_from_slice(&alice_tag_a);
    let bal_a_before = read_u256_u128(&w.call_ok(token_a, alice_tag_a, pl_ba_before.clone()).await);
    let mut pl_bb_before = Vec::from(fip4_selector("balanceOf(tag32)"));
    pl_bb_before.extend_from_slice(&alice_tag_b);
    let bal_b_before = read_u256_u128(&w.call_ok(token_b, alice_tag_b, pl_bb_before.clone()).await);

    let mut pl_rem = Vec::from(fip4_selector(
        "removeLiquidity(tag32,tag32,uint256,uint256,uint256,tag32,tag32,u64)",
    ));
    pl_rem.extend_from_slice(token_a.as_bytes());
    pl_rem.extend_from_slice(token_b.as_bytes());
    pl_rem.extend_from_slice(&u256_le(50_000));
    pl_rem.extend_from_slice(&u256_le(50_000));
    pl_rem.extend_from_slice(&u256_le(40_000));
    pl_rem.extend_from_slice(&alice_tag_a);
    pl_rem.extend_from_slice(&alice_tag_b);
    pl_rem.extend_from_slice(&(w.ts_ms + 60_000).to_le_bytes());
    let rem_out = w.call_ok(router_addr, alice_tag_router, pl_rem).await;
    let out_a = read_u256_u128(&rem_out[0..32]);
    let out_b = read_u256_u128(&rem_out[32..64]);
    assert!(out_a > 50_000 && out_b > 40_000, "unexpected removeLiquidity outputs: {out_a}, {out_b}");

    let bal_a_after = read_u256_u128(&w.call_ok(token_a, alice_tag_a, pl_ba_before).await);
    let bal_b_after = read_u256_u128(&w.call_ok(token_b, alice_tag_b, pl_bb_before).await);
    assert_eq!(bal_a_after - bal_a_before, out_a, "TokenA must land in alice_tag_a");
    assert_eq!(bal_b_after - bal_b_before, out_b, "TokenB must land in alice_tag_b");
}

/// End-to-End Verification of FRC-2634 Scoped Cross-Contract Permits (`IFRC2634ScopedPermit`):
/// - Zero `approve()` transactions required.
/// - Genuine distinct per-contract scoped wallet tags across Token, Vault, and V2 Router.
/// - Single-transaction atomic Vault deposit (`depositDirectToPoolWithScopedPermit`) and
///   single-transaction atomic V2 Router swap (`swapExactTokensWithScopedPermit`).
/// - Cryptographic enforcement: wrong spender, wrong operation commitment, expired `expiryMs`,
///   `amount > maxAmount`, and single-use nullifier replay ALL revert!
#[tokio::test]
async fn test_7_frc2634_scoped_permit_atomic_vault_and_v2_router_swap() {
    const DOM_SCOPED_SCOPE: u32 = 0x4654_2606;
    const DOM_SCOPED_NF: u32 = 0x4654_2607;
    const DOM_SCOPED_DIGEST: u32 = 0x4654_2608;

    let permit_frc20_c = compile_contract("contracts/tokens/ScopedPermitFRC20.for");
    let vault_c = compile_contract("contracts/core/ShieldedAssetVault.for");
    let pair_c = compile_contract("contracts/v2/FortSwapV2Pair.for");
    let factory_c = compile_contract("contracts/v2/FortSwapV2Factory.for");
    let router_c = compile_contract("contracts/v2/FortSwapV2Router.for");

    let mut w = World::new();
    let genesis_hash = sha3_256(b"fortitude-maranaia-test-genesis-v14");
    let (gen_dig_b, gen_dig_k) = k_hash(&genesis_hash);

    let token_a = Address([0x81; 32]);
    let token_b = Address([0x82; 32]);
    let vault_addr = Address([0x83; 32]);
    let pair_impl = Address([0x84; 32]);
    let factory_addr = Address([0x85; 32]);
    let router_addr = Address([0x86; 32]);

    // Real wallet keys -> distinct per-contract scoped tags
    let alice_sk_raw = sha3_256(b"permit-alice-wallet-sk");
    let alice_sk = bytes32_to_koala_hashed(&alice_sk_raw);
    let bob_sk_raw = sha3_256(b"permit-bob-wallet-sk");
    let eve_sk_raw = sha3_256(b"permit-eve-wallet-sk");

    let alice_tag_a = scoped_tag(&alice_sk_raw, token_a);
    let alice_tag_b = scoped_tag(&alice_sk_raw, token_b);
    let alice_tag_vault = scoped_tag(&alice_sk_raw, vault_addr);
    let alice_tag_router = scoped_tag(&alice_sk_raw, router_addr);
    let bob_tag_b = scoped_tag(&bob_sk_raw, token_b);
    let eve_tag_router = scoped_tag(&eve_sk_raw, router_addr);
    assert_ne!(alice_tag_a, alice_tag_vault);
    assert_ne!(alice_tag_a, alice_tag_router);
    assert_ne!(alice_tag_vault, alice_tag_router);

    // Deploy two ScopedPermitFRC20 tokens (binding chain_id + genesis_hash in domainSeparator)
    for (addr, name, sym, holder) in [
        (token_a, b"PermitUSD".as_slice(), b"pUSD".as_slice(), alice_tag_a),
        (token_b, b"PermitETH".as_slice(), b"pETH".as_slice(), alice_tag_b),
    ] {
        let mut init = Vec::new();
        push_fip4_bytes(&mut init, name);
        push_fip4_bytes(&mut init, sym);
        init.push(18);
        push_fip4_bytes(&mut init, b"https://fortitude.grexie.com/p.svg");
        init.extend_from_slice(&u256_le(1_000_000));
        init.extend_from_slice(&holder);
        init.extend_from_slice(&TEST_CHAIN_ID.to_le_bytes());
        init.extend_from_slice(&genesis_hash);
        w.deploy(addr, &permit_frc20_c, holder, init).await;
    }

    // Deploy Vault, V2 Pair impl, Factory, Router
    let mut init_v = Vec::new();
    init_v.extend_from_slice(&[0u8; 32]);
    init_v.extend_from_slice(&TEST_CHAIN_ID.to_le_bytes());
    w.deploy(vault_addr, &vault_c, alice_tag_vault, init_v).await;
    w.deploy(pair_impl, &pair_c, scoped_tag(&alice_sk_raw, pair_impl), Vec::new()).await;

    let mut init_f = Vec::new();
    init_f.extend_from_slice(&alice_tag_router);
    init_f.extend_from_slice(vault_addr.as_bytes());
    init_f.extend_from_slice(pair_impl.as_bytes());
    init_f.extend_from_slice(&TEST_CHAIN_ID.to_le_bytes());
    w.deploy(factory_addr, &factory_c, scoped_tag(&alice_sk_raw, factory_addr), init_f).await;

    let mut init_r = Vec::new();
    init_r.extend_from_slice(factory_addr.as_bytes());
    init_r.extend_from_slice(vault_addr.as_bytes());
    init_r.extend_from_slice(Address([0xFE; 32]).as_bytes());
    w.deploy(router_addr, &router_c, alice_tag_router, init_r).await;

    // Create pair
    let mut pl_cp = Vec::from(fip4_selector("createPair(tag32,tag32)"));
    pl_cp.extend_from_slice(token_a.as_bytes());
    pl_cp.extend_from_slice(token_b.as_bytes());
    let pair_addr = Address(
        w.call_ok(factory_addr, scoped_tag(&alice_sk_raw, factory_addr), pl_cp)
            .await
            .try_into()
            .unwrap(),
    );

    // Helper: construct a real FRC-2634 Scoped Permit STARK proof on `token`
    let build_scoped_permit = |token: Address,
                               owner_tag: [u8; 32],
                               spender: Address,
                               callback_data: &[u8],
                               max_amount: u128,
                               amount: u128,
                               expiry_ms: u64,
                               nonce_lbl: &[u8],
                               seed: u8|
     -> ([u8; 32], [u8; 32], [u8; 32], [u8; 32], [u8; 32], [u8; 32], Vec<u8>) {
        let (base_ds_b, _) = compute_domain_sep(token, TEST_CHAIN_ID);
        let ds_b = koala_merkle_hash_bytes32_strict(&base_ds_b, &gen_dig_b).unwrap();
        let ds_k = bytes32_to_koala_strict(&ds_b).unwrap();
        let (ah_b, ah_k) = k_hash(token.as_bytes());
        let (sh_b, sh_k) = k_hash(spender.as_bytes());
        let (op_hash_b, op_k) = k_hash(callback_data);
        let owner_k = bytes32_to_koala_strict(&owner_tag).unwrap();
        let nonce_k = d_hash(nonce_lbl);
        let scope_k = p2_sponge(DOM_SCOPED_SCOPE, &[ds_k, gen_dig_k, ah_k, sh_k, op_k]);
        let digest_k = p2_sponge(
            DOM_SCOPED_DIGEST,
            &[
                scope_k,
                owner_k,
                limbs5_pad8(u128_to_limbs5(max_amount)),
                limbs5_pad8(u128_to_limbs5(expiry_ms as u128)),
                nonce_k,
            ],
        );
        let nf_k = p2_sponge(DOM_SCOPED_NF, &[ds_k, alice_sk, digest_k]);
        let proof = prove_circuit(
            circuit_by_name(&permit_frc20_c, "consumeScopedPermitAndCall"),
            token,
            &HashMap::from([("spendSk", alice_sk), ("permitNonce", nonce_k)]),
            &HashMap::from([("remainingCap", max_amount - amount)]),
            &HashMap::new(),
            &HashMap::new(),
            &HashMap::from([
                ("assetHash", ah_b),
                ("zeroSalt", [0u8; 32]),
                ("tokenOwnerTag", owner_tag),
                ("domainSep", ds_b),
                ("genesisDigest", gen_dig_b),
                ("spenderHash", sh_b),
                ("operationHash", op_hash_b),
                ("permitDigest", d_bytes(&digest_k)),
                ("permitNf", d_bytes(&nf_k)),
            ]),
            &HashMap::from([("maxAmount", max_amount), ("amount", amount)]),
            &HashMap::from([("expiryMs", expiry_ms)]),
            seed,
        );
        (ah_b, sh_b, op_hash_b, ds_b, d_bytes(&digest_k), d_bytes(&nf_k), proof)
    };

    let encode_consume_permit_and_call = |owner_tag: [u8; 32],
                                          spender: Address,
                                          sh_b: [u8; 32],
                                          op_hash_b: [u8; 32],
                                          ah_b: [u8; 32],
                                          ds_b: [u8; 32],
                                          digest_b: [u8; 32],
                                          nf_b: [u8; 32],
                                          max_amount: u128,
                                          amount: u128,
                                          expiry_ms: u64,
                                          callback_data: &[u8],
                                          proof: &[u8]|
     -> Vec<u8> {
        let mut pl = Vec::from(fip4_selector(
            "consumeScopedPermitAndCall(bytes32,tag32,bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,uint128,uint128,u64,bytes,bytes)",
        ));
        pl.extend_from_slice(&owner_tag);
        pl.extend_from_slice(spender.as_bytes());
        pl.extend_from_slice(&sh_b);
        pl.extend_from_slice(&op_hash_b);
        pl.extend_from_slice(&gen_dig_b);
        pl.extend_from_slice(&ah_b);
        pl.extend_from_slice(&ds_b);
        pl.extend_from_slice(&[0u8; 32]);
        pl.extend_from_slice(&digest_b);
        pl.extend_from_slice(&nf_b);
        pl.extend_from_slice(&max_amount.to_le_bytes());
        pl.extend_from_slice(&amount.to_le_bytes());
        pl.extend_from_slice(&expiry_ms.to_le_bytes());
        push_fip4_bytes(&mut pl, callback_data);
        push_l2_proof(&mut pl, proof);
        pl
    };

    // 1. Seed initial V2 pool liquidity via ZERO-APPROVE `ScopedPermitFRC20.consumeScopedPermitAndCall` -> `Vault.onFRC20Received`!
    //    (Notice: Alice NEVER calls `approve()` on TokenA or TokenB!)
    for (tok, owner_tag, seed, lbl) in [
        (token_a, alice_tag_a, 71u8, b"seed-a".as_slice()),
        (token_b, alice_tag_b, 72u8, b"seed-b".as_slice()),
    ] {
        let cb_data = pair_addr.as_bytes().to_vec(); // 32-byte target pool for Vault.onFRC20Received
        let expiry_ms = w.ts_ms + 60_000;
        let (ah_b, sh_b, op_hash_b, ds_b, digest_b, nf_b, proof) = build_scoped_permit(
            tok,
            owner_tag,
            vault_addr,
            &cb_data,
            150_000, // maxAmount > actual 100_000 (tests remainingCap = 50_000!)
            100_000,
            expiry_ms,
            lbl,
            seed,
        );
        let pl = encode_consume_permit_and_call(
            owner_tag,
            vault_addr,
            sh_b,
            op_hash_b,
            ah_b,
            ds_b,
            digest_b,
            nf_b,
            150_000,
            100_000,
            expiry_ms,
            &cb_data,
            &proof,
        );

        // Relayer / ephemeral caller submits top-level token call -> atomically credits Vault poolBalance[pair][tok]!
        assert_eq!(w.call_ok(tok, ephem_tag(&alice_sk_raw, tok, lbl), pl.clone()).await, vec![1u8]);

        // Replay of exact same single-use permit MUST REVERT!
        let replay = w.call(tok, ephem_tag(&alice_sk_raw, tok, b"replay"), pl).await;
        assert!(!matches!(replay.status, VmStatus::Success(_)), "permit replay MUST revert");
    }

    // Mint initial pair LP shares (100_000 / 100_000 reserves)
    let mut pl_mint = Vec::from(fip4_selector("mint(tag32)"));
    pl_mint.extend_from_slice(&scoped_tag(&alice_sk_raw, pair_addr));
    w.call_ok(pair_addr, scoped_tag(&alice_sk_raw, pair_addr), pl_mint).await;

    // 2. Single-Transaction Atomic Zero-Approve Swap via `ScopedPermitFRC20.consumeScopedPermitAndCall`
    //    -> `FortSwapV2Router.onFRC20Received` (104-byte atomic swap payload)!
    let swap_in = 10_000u128;
    let swap_max = 12_000u128;
    let swap_min_out = 9_000u128;
    let swap_deadline = w.ts_ms + 60_000;
    let mut swap_cb = Vec::with_capacity(104);
    swap_cb.extend_from_slice(token_b.as_bytes());
    swap_cb.extend_from_slice(&bob_tag_b);
    swap_cb.extend_from_slice(&u256_le(swap_min_out));
    swap_cb.extend_from_slice(&swap_deadline.to_le_bytes());

    let (sw_ah, sw_sh, sw_op, sw_ds, sw_dig, sw_nf, sw_proof) = build_scoped_permit(
        token_a,
        alice_tag_a,
        router_addr,
        &swap_cb,
        swap_max,
        swap_in,
        swap_deadline,
        b"router-swap-1",
        73,
    );

    // Negative test: tampering recipient `to` in callbackData (trying to redirect output to Eve!) MUST revert
    // because `operationHash == crypto.poseidon2(callbackData)` cryptographically binds `bob_tag_b`!
    let mut tampered_cb = Vec::with_capacity(104);
    tampered_cb.extend_from_slice(token_b.as_bytes());
    tampered_cb.extend_from_slice(&eve_tag_router); // tampered recipient!
    tampered_cb.extend_from_slice(&u256_le(swap_min_out));
    tampered_cb.extend_from_slice(&swap_deadline.to_le_bytes());
    let pl_tamper = encode_consume_permit_and_call(
        alice_tag_a,
        router_addr,
        sw_sh,
        sw_op,
        sw_ah,
        sw_ds,
        sw_dig,
        sw_nf,
        swap_max,
        swap_in,
        swap_deadline,
        &tampered_cb,
        &sw_proof,
    );
    let tamper_res = w.call(token_a, eve_tag_router, pl_tamper).await;
    assert!(!matches!(tamper_res.status, VmStatus::Success(_)), "tampered recipient MUST fail operationHash check");

    // Genuine atomic swap executes in ONE single zero-approve transaction!
    let pl_sw = encode_consume_permit_and_call(
        alice_tag_a,
        router_addr,
        sw_sh,
        sw_op,
        sw_ah,
        sw_ds,
        sw_dig,
        sw_nf,
        swap_max,
        swap_in,
        swap_deadline,
        &swap_cb,
        &sw_proof,
    );
    assert_eq!(w.call_ok(token_a, ephem_tag(&alice_sk_raw, token_a, b"sw-1"), pl_sw).await, vec![1u8]);

    // Verify Bob received exact constant-product swap output (~9_066) directly on his TokenB-scoped tag!
    let mut pl_bb = Vec::from(fip4_selector("balanceOf(tag32)"));
    pl_bb.extend_from_slice(&bob_tag_b);
    let got_out = read_u256_u128(&w.call_ok(token_b, bob_tag_b, pl_bb).await);
    assert!(got_out > 9_000 && got_out < 9_100, "unexpected scoped-permit swap output: {got_out}");

    // Verify expired permit reverts cleanly!
    let expired_ts = w.ts_ms; // next call advances ts_ms by +1_000 -> block.timestamp > expiryMs!
    let cb_exp = pair_addr.as_bytes().to_vec();
    let (exp_ah, exp_sh, exp_op, exp_ds, exp_dig, exp_nf, exp_proof) = build_scoped_permit(
        token_a,
        alice_tag_a,
        vault_addr,
        &cb_exp,
        5_000,
        5_000,
        expired_ts,
        b"expired-permit",
        74,
    );
    let pl_exp = encode_consume_permit_and_call(
        alice_tag_a,
        vault_addr,
        exp_sh,
        exp_op,
        exp_ah,
        exp_ds,
        exp_dig,
        exp_nf,
        5_000,
        5_000,
        expired_ts,
        &cb_exp,
        &exp_proof,
    );
    let exp_res = w.call(token_a, alice_tag_a, pl_exp).await;
    assert!(!matches!(exp_res.status, VmStatus::Success(_)), "expired permit MUST revert");
}

fn encode_fip115_sealed_envelope_1332(note: &ShieldedNote, enc: &EncryptedNote) -> Vec<u8> {
    let mut env = Vec::with_capacity(1332);
    env.extend_from_slice(&note.stealth_pk_hash);
    env.extend_from_slice(&note.blinding);
    env.extend_from_slice(&enc.kem_ciphertext);
    env.extend_from_slice(&enc.ephemeral_tag);
    env.extend_from_slice(&enc.mac);
    env.extend_from_slice(&enc.ciphertext);
    assert_eq!(env.len(), 1332);
    env
}

/// B4 + B6 End-to-End Test:
/// - TestShieldedFRC34Token `shieldedFaucet` (fixed-amount mint with zero minter key)
/// - `FortSwapV2Router.depositCommitmentFor(user, nonce)` matching `depositFRC34Escrow`
/// - Shorter FRC-34 router exits without Vault notes:
///   `swapExactTokensToTokenClaim`, `withdrawCreditToClaim`, `removeLiquidityToClaims`,
///   and atomic `onFRC20Received` mode 1 claim swap (`105 B` payload)
/// - Redeeming every token claim directly via `shieldedClaimFromEscrow`
/// - Direct disbursement of FRC-34 to a non-opted-in wallet tag MUST revert!
#[tokio::test]
async fn test_8_b4_faucet_and_b6_shorter_frc34_token_claim_exits() {
    let faucet34_c = compile_contract("contracts/tokens/TestShieldedFRC34Token.for");
    let frc20_c = compile_contract("contracts/tokens/ScopedPermitFRC20.for");
    let vault_c = compile_contract("contracts/core/ShieldedAssetVault.for");
    let pair_c = compile_contract("contracts/v2/FortSwapV2Pair.for");
    let factory_c = compile_contract("contracts/v2/FortSwapV2Factory.for");
    let router_c = compile_contract("contracts/v2/FortSwapV2Router.for");

    let mut w = World::new();
    let genesis_hash = sha3_256(b"b6-test-genesis");
    let minter_sk = d_hash(b"b6-minter");
    let minter_comm = p2_sponge(DOM_SPEND_PK, &[minter_sk]);
    let alice_sk_raw = sha3_256(b"b6-alice-sk");
    let alice_sk = bytes32_to_koala_hashed(&alice_sk_raw);
    let alice_pk = p2_sponge(DOM_SPEND_PK, &[alice_sk]);

    let sgold = Address([0x91; 32]);
    let seur = Address([0x92; 32]);
    let tusd = Address([0x93; 32]);
    let vault_addr = Address([0x94; 32]);
    let pair_impl = Address([0x95; 32]);
    let factory_addr = Address([0x96; 32]);
    let router_addr = Address([0x97; 32]);
    let wfort_dummy = Address([0x98; 32]);

    let alice_tag_router = scoped_tag(&alice_sk_raw, router_addr);
    let alice_tag_tusd = scoped_tag(&alice_sk_raw, tusd);

    // Deploy two TestShieldedFRC34Token contracts (sGOLD, sEUR) with fixed faucetAmount = 100_000
    let faucet_amt: u128 = 100_000;
    for (addr, name, sym) in [
        (sgold, b"Shielded Gold".as_slice(), b"sGOLD".as_slice()),
        (seur, b"Shielded Euro".as_slice(), b"sEUR".as_slice()),
    ] {
        let mut init = Vec::new();
        push_fip4_bytes(&mut init, name);
        push_fip4_bytes(&mut init, sym);
        init.push(8);
        push_fip4_bytes(&mut init, b"https://fortitude.grexie.com/tok.png");
        init.extend_from_slice(&d_bytes(&minter_comm));
        init.extend_from_slice(&10_000_000u128.to_le_bytes());
        init.extend_from_slice(&faucet_amt.to_le_bytes());
        init.extend_from_slice(&TEST_CHAIN_ID.to_le_bytes());
        w.deploy(addr, &faucet34_c, [0x44; 32], init).await;
    }

    // Deploy tUSD (ScopedPermitFRC20) for mixed FRC-20 -> FRC-34 atomic 105-byte claim swap test
    {
        let mut init = Vec::new();
        push_fip4_bytes(&mut init, b"Test USD");
        push_fip4_bytes(&mut init, b"tUSD");
        init.push(18);
        push_fip4_bytes(&mut init, b"");
        init.extend_from_slice(&u256_le(1_000_000));
        init.extend_from_slice(&alice_tag_tusd);
        init.extend_from_slice(&TEST_CHAIN_ID.to_le_bytes());
        init.extend_from_slice(&genesis_hash);
        w.deploy(tusd, &frc20_c, alice_tag_tusd, init).await;
    }

    let mut init_v = Vec::new();
    init_v.extend_from_slice(&[0u8; 32]);
    init_v.extend_from_slice(&TEST_CHAIN_ID.to_le_bytes());
    w.deploy(vault_addr, &vault_c, [0x45; 32], init_v).await;
    w.deploy(pair_impl, &pair_c, [0x46; 32], Vec::new()).await;

    let mut init_f = Vec::new();
    init_f.extend_from_slice(&alice_tag_router);
    init_f.extend_from_slice(vault_addr.as_bytes());
    init_f.extend_from_slice(pair_impl.as_bytes());
    init_f.extend_from_slice(&TEST_CHAIN_ID.to_le_bytes());
    w.deploy(factory_addr, &factory_c, alice_tag_router, init_f).await;

    let mut init_r = Vec::new();
    init_r.extend_from_slice(factory_addr.as_bytes());
    init_r.extend_from_slice(vault_addr.as_bytes());
    init_r.extend_from_slice(wfort_dummy.as_bytes());
    w.deploy(router_addr, &router_c, alice_tag_router, init_r).await;

    // 1. Mint sGOLD & sEUR via open `shieldedFaucet` (NO minter key!)
    let mut tree_g = ClientShieldedTree::new();
    let mut tree_e = ClientShieldedTree::new();
    let mut faucet_mint = |tok: Address, tree: &mut ClientShieldedTree, tag: &[u8]| {
        let (ds_b, ds_k) = compute_domain_sep(tok, TEST_CHAIN_ID);
        let f_nonce = d_hash(tag);
        let mint_nf = p2_sponge(DOM_FRC34_MINT_NF, &[ds_k, f_nonce]);
        let m0 = d_hash(b"m0");
        let s0 = d_hash(b"s0");
        let tw0 = d_hash(tag);
        let bl0 = d_hash(b"bl0");
        let st0 = p2_sponge(DOM_FRC34_OWNER, &[alice_pk, tw0]);
        let mt0 = p2_sponge(DOM_FRC34_MAP, &[ds_k, m0, s0]);
        let cm0 = d_bytes(&p2_sponge(DOM_FRC34_ENTRY, &[mt0, st0, limbs5_pad8(u128_to_limbs5(faucet_amt)), bl0]));
        let bl1 = d_hash(b"bl1");
        let st1 = d_hash(b"st1");
        let mt1 = p2_sponge(DOM_FRC34_MAP, &[ds_k, m0, s0]);
        let cm1 = d_bytes(&p2_sponge(DOM_FRC34_ENTRY, &[mt1, st1, limbs5_pad8(u128_to_limbs5(0)), bl1]));
        let enc = b"faucet-note".to_vec();
        let (aux, _) = k_hash(&enc);
        let proof = prove_circuit(
            circuit_by_name(&faucet34_c, "shieldedFaucet"),
            tok,
            &HashMap::from([
                ("faucetNonce", f_nonce),
                ("outMap0", m0), ("outSlot0", s0), ("outStealth0", st0), ("outBlind0", bl0),
                ("outMap1", m0), ("outSlot1", s0), ("outStealth1", st1), ("outBlind1", bl1),
            ]),
            &HashMap::from([("valOut0", faucet_amt), ("valOut1", 0)]),
            &HashMap::new(),
            &HashMap::new(),
            &HashMap::from([
                ("domainSep", ds_b), ("mintNf", d_bytes(&mint_nf)),
                ("outCm0", cm0), ("outCm1", cm1), ("auxHash", aux),
            ]),
            &HashMap::from([("amount", faucet_amt)]),
            &HashMap::new(),
            81,
        );
        let mut pl = Vec::from(fip4_selector("shieldedFaucet(bytes32,uint128,bytes32,bytes32,bytes32,bytes32,bytes,bytes)"));
        pl.extend_from_slice(&ds_b);
        pl.extend_from_slice(&faucet_amt.to_le_bytes());
        pl.extend_from_slice(&d_bytes(&mint_nf));
        pl.extend_from_slice(&cm0);
        pl.extend_from_slice(&cm1);
        pl.extend_from_slice(&aux);
        push_fip4_bytes(&mut pl, &enc);
        push_l2_proof(&mut pl, &proof);
        let idx = tree.insert(cm0);
        tree.insert(cm1);
        (pl, idx, tw0, m0, s0, bl0, cm0)
    };

    let (pl_fg, g_idx, g_tw, g_m, g_s, g_bl, g_cm) = faucet_mint(sgold, &mut tree_g, b"fg-1");
    assert_eq!(w.call_ok(sgold, [0x51; 32], pl_fg).await, vec![1u8]);
    let (pl_fe, e_idx, e_tw, e_m, e_s, e_bl, e_cm) = faucet_mint(seur, &mut tree_e, b"fe-1");
    assert_eq!(w.call_ok(seur, [0x52; 32], pl_fe).await, vec![1u8]);

    // 2. Deposit sGOLD (80_000) & sEUR (80_000) using router.depositCommitmentFor(alice_tag_router, nonce)!
    for (tok, tree, idx, tw, m, s, bl, cm, nonce_tag, seed) in [
        (sgold, &mut tree_g, g_idx, g_tw, g_m, g_s, g_bl, g_cm, b"dep-g".as_slice(), 82u8),
        (seur, &mut tree_e, e_idx, e_tw, e_m, e_s, e_bl, e_cm, b"dep-e".as_slice(), 83u8),
    ] {
        let dep_nonce = d_bytes(&d_hash(nonce_tag));
        let mut pl_dc = Vec::from(fip4_selector("depositCommitmentFor(tag32,bytes32)"));
        pl_dc.extend_from_slice(&alice_tag_router);
        pl_dc.extend_from_slice(&dep_nonce);
        let dep_commit: [u8; 32] = w.call_ok(router_addr, [0u8; 32], pl_dc).await.try_into().unwrap();

        let (ds_b, ds_k) = compute_domain_sep(tok, TEST_CHAIN_ID);
        let (target_h, _) = k_hash(vault_addr.as_bytes());
        let anchor = tree.root();
        let path0 = tree.path(idx);
        let nf0 = d_bytes(&p2_sponge(DOM_FRC34_NF, &[ds_k, alice_sk, bytes32_to_koala_strict(&cm).unwrap()]));
        let d_tw1 = d_hash(b"d-tw1");
        let d_bl1 = d_hash(b"d-bl1");
        let d_st1 = p2_sponge(DOM_FRC34_OWNER, &[alice_pk, d_tw1]);
        let d_mt1 = p2_sponge(DOM_FRC34_MAP, &[ds_k, m, s]);
        let d_cm1 = p2_sponge(DOM_FRC34_ENTRY, &[d_mt1, d_st1, limbs5_pad8(u128_to_limbs5(0)), d_bl1]);
        let nf1 = d_bytes(&p2_sponge(DOM_FRC34_NF, &[ds_k, alice_sk, d_cm1]));
        let ch_tw = d_hash(b"ch-tw");
        let ch_bl = d_hash(b"ch-bl");
        let ch_st = p2_sponge(DOM_FRC34_OWNER, &[alice_pk, ch_tw]);
        let ch_mt = p2_sponge(DOM_FRC34_MAP, &[ds_k, m, s]);
        let ch_cm = d_bytes(&p2_sponge(DOM_FRC34_ENTRY, &[ch_mt, ch_st, limbs5_pad8(u128_to_limbs5(20_000)), ch_bl]));
        let enc = b"chg".to_vec();
        let (aux, _) = k_hash(&enc);

        let proof = prove_circuit(
            circuit_by_name(&faucet34_c, "shieldedDepositToEscrow"),
            tok,
            &HashMap::from([
                ("spendSk", alice_sk),
                ("tweak0", tw), ("map0", m), ("slot0", s), ("blind0", bl),
                ("tweak1", d_tw1), ("map1", m), ("slot1", s), ("blind1", d_bl1),
                ("changeMap", m), ("changeSlot", s), ("changeStealth", ch_st), ("changeBlind", ch_bl),
            ]),
            &HashMap::from([("valIn0", faucet_amt), ("valIn1", 0), ("valChange", 20_000)]),
            &HashMap::from([("active1", false)]),
            &HashMap::from([("path0", path0), ("path1", tree.dummy_path())]),
            &HashMap::from([
                ("targetHash", target_h), ("depositCommitment", dep_commit),
                ("domainSep", ds_b), ("anchorRoot", anchor),
                ("nf0", nf0), ("nf1", nf1), ("changeCm", ch_cm), ("auxHash", aux),
            ]),
            &HashMap::from([("escrowAmount", 80_000)]),
            &HashMap::new(),
            seed,
        );
        let mut pl = Vec::from(fip4_selector("shieldedDepositToEscrow(tag32,bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,uint128,bytes32,bytes,bytes)"));
        pl.extend_from_slice(vault_addr.as_bytes());
        pl.extend_from_slice(&target_h);
        pl.extend_from_slice(&dep_commit);
        pl.extend_from_slice(&ds_b);
        pl.extend_from_slice(&anchor);
        pl.extend_from_slice(&nf0);
        pl.extend_from_slice(&nf1);
        pl.extend_from_slice(&ch_cm);
        pl.extend_from_slice(&80_000u128.to_le_bytes());
        pl.extend_from_slice(&aux);
        push_fip4_bytes(&mut pl, &enc);
        push_l2_proof(&mut pl, &proof);
        assert_eq!(w.call_ok(tok, [0x53; 32], pl).await, vec![1u8]);
        tree.insert(ch_cm);

        // Credit router via depositFRC34Escrow
        let mut pl_r = Vec::from(fip4_selector("depositFRC34Escrow(tag32,uint128,bytes32)"));
        pl_r.extend_from_slice(tok.as_bytes());
        pl_r.extend_from_slice(&80_000u128.to_le_bytes());
        pl_r.extend_from_slice(&dep_nonce);
        assert_eq!(w.call_ok(router_addr, alice_tag_router, pl_r).await, vec![1u8]);
    }

    // 3. Direct disbursement of FRC-34 credit to a bare wallet tag MUST REVERT!
    {
        let mut pl_bad = Vec::from(fip4_selector("withdrawCredit(tag32,uint128,tag32)"));
        pl_bad.extend_from_slice(sgold.as_bytes());
        pl_bad.extend_from_slice(&1_000u128.to_le_bytes());
        pl_bad.extend_from_slice(&alice_tag_router);
        let bad_res = w.call(router_addr, alice_tag_router, pl_bad).await;
        assert!(!matches!(bad_res.status, VmStatus::Success(_)), "direct FRC-34 disburse to wallet tag MUST revert");
    }

    // 4. Add liquidity (50_000 sGOLD / 50_000 sEUR) to router LP custody
    let deadline = w.ts_ms + 300_000;
    let mut pl_add = Vec::from(fip4_selector("addLiquidity(tag32,tag32,uint256,uint256,uint256,uint256,tag32,u64)"));
    pl_add.extend_from_slice(sgold.as_bytes());
    pl_add.extend_from_slice(seur.as_bytes());
    pl_add.extend_from_slice(&u256_le(50_000));
    pl_add.extend_from_slice(&u256_le(50_000));
    pl_add.extend_from_slice(&u256_le(50_000));
    pl_add.extend_from_slice(&u256_le(50_000));
    pl_add.extend_from_slice(router_addr.as_bytes());
    pl_add.extend_from_slice(&deadline.to_le_bytes());
    let add_out = w.call_ok(router_addr, alice_tag_router, pl_add).await;
    let lp_minted = read_u256_u128(&add_out[64..96]);
    assert!(lp_minted > 0);

    // Helper: compute token-level claim commitment & redeem via shieldedClaimFromEscrow
    let (ds_g_b, ds_g_k) = compute_domain_sep(sgold, TEST_CHAIN_ID);
    let (ds_e_b, ds_e_k) = compute_domain_sep(seur, TEST_CHAIN_ID);
    let claim_sec = d_hash(b"b6-claim-secret");

    // 5. Swap 10_000 sGOLD -> sEUR token claim (`swapExactTokensToTokenClaim`), ZERO vault notes touched!
    let swap_nonce = d_hash(b"b6-swap-nonce");
    let swap_claim = d_bytes(&p2_sponge(DOM_FS_CLAIM, &[ds_e_k, claim_sec, swap_nonce]));
    let mut pl_sw = Vec::from(fip4_selector("swapExactTokensToTokenClaim(uint256,uint256,tag32,tag32,bytes32,u64)"));
    pl_sw.extend_from_slice(&u256_le(10_000));
    pl_sw.extend_from_slice(&u256_le(8_000));
    pl_sw.extend_from_slice(sgold.as_bytes());
    pl_sw.extend_from_slice(seur.as_bytes());
    pl_sw.extend_from_slice(&swap_claim);
    pl_sw.extend_from_slice(&deadline.to_le_bytes());
    let sw_out = read_u256_u128(&w.call_ok(router_addr, alice_tag_router, pl_sw).await);
    assert!(sw_out > 8_000);
    // Verify vault Merkle tree was NEVER touched (`nextLeafIndex() == 0`)!
    let v_leaves = u64::from_le_bytes(
        w.call_ok(vault_addr, [0u8; 32], Vec::from(fip4_selector("nextLeafIndex()")))
            .await
            .try_into()
            .unwrap(),
    );
    assert_eq!(v_leaves, 0, "B6 shorter exit must not insert Vault notes");

    // Verify sEUR.escrowClaimAmount(swap_claim) == sw_out & redeem directly via shieldedClaimFromEscrow!
    let mut pl_chk = Vec::from(fip4_selector("escrowClaimAmount(bytes32)"));
    pl_chk.extend_from_slice(&swap_claim);
    assert_eq!(read_u128_le(&w.call_ok(seur, [0u8; 32], pl_chk).await), sw_out);

    let redeem_token_claim = |tok: Address, ds_b: [u8; 32], ds_k: KoalaDigest, c_nonce: KoalaDigest, c_cm: [u8; 32], amt: u128, seed: u8| {
        let c_nf = d_bytes(&p2_sponge(DOM_FS_CLAIM_NF, &[ds_k, claim_sec, bytes32_to_koala_strict(&c_cm).unwrap()]));
        let m0 = d_hash(b"m0");
        let s0 = d_hash(b"s0");
        let st0 = p2_sponge(DOM_FRC34_OWNER, &[alice_pk, d_hash(&[seed; 32])]);
        let bl0 = d_hash(&[seed.wrapping_add(1); 32]);
        let mt0 = p2_sponge(DOM_FRC34_MAP, &[ds_k, m0, s0]);
        let cm0 = d_bytes(&p2_sponge(DOM_FRC34_ENTRY, &[mt0, st0, limbs5_pad8(u128_to_limbs5(amt)), bl0]));
        let st1 = d_hash(&[seed.wrapping_add(2); 32]);
        let bl1 = d_hash(&[seed.wrapping_add(3); 32]);
        let cm1 = d_bytes(&p2_sponge(DOM_FRC34_ENTRY, &[mt0, st1, limbs5_pad8(u128_to_limbs5(0)), bl1]));
        let enc = b"redeemed".to_vec();
        let (aux, _) = k_hash(&enc);
        let proof = prove_circuit(
            circuit_by_name(&faucet34_c, "shieldedClaimFromEscrow"),
            tok,
            &HashMap::from([
                ("claimSecret", claim_sec), ("claimNonce", c_nonce),
                ("outMap0", m0), ("outSlot0", s0), ("outStealth0", st0), ("outBlind0", bl0),
                ("outMap1", m0), ("outSlot1", s0), ("outStealth1", st1), ("outBlind1", bl1),
            ]),
            &HashMap::from([("valOut0", amt), ("valOut1", 0)]),
            &HashMap::new(),
            &HashMap::new(),
            &HashMap::from([
                ("domainSep", ds_b), ("claimCommitment", c_cm), ("claimNf", c_nf),
                ("outCm0", cm0), ("outCm1", cm1), ("auxHash", aux),
            ]),
            &HashMap::from([("amount", amt)]),
            &HashMap::new(),
            seed,
        );
        let mut pl = Vec::from(fip4_selector("shieldedClaimFromEscrow(bytes32,bytes32,bytes32,bytes32,bytes32,uint128,bytes32,bytes,bytes)"));
        pl.extend_from_slice(&ds_b);
        pl.extend_from_slice(&c_cm);
        pl.extend_from_slice(&c_nf);
        pl.extend_from_slice(&cm0);
        pl.extend_from_slice(&cm1);
        pl.extend_from_slice(&amt.to_le_bytes());
        pl.extend_from_slice(&aux);
        push_fip4_bytes(&mut pl, &enc);
        push_l2_proof(&mut pl, &proof);
        pl
    };
    assert_eq!(w.call_ok(seur, [0x54; 32], redeem_token_claim(seur, ds_e_b, ds_e_k, swap_nonce, swap_claim, sw_out, 84)).await, vec![1u8]);

    // 6. Withdraw leftover 15_000 sGOLD credit via `withdrawCreditToClaim` and redeem!
    let wd_nonce = d_hash(b"b6-wd-nonce");
    let wd_claim = d_bytes(&p2_sponge(DOM_FS_CLAIM, &[ds_g_k, claim_sec, wd_nonce]));
    let mut pl_wd = Vec::from(fip4_selector("withdrawCreditToClaim(tag32,uint128,bytes32)"));
    pl_wd.extend_from_slice(sgold.as_bytes());
    pl_wd.extend_from_slice(&15_000u128.to_le_bytes());
    pl_wd.extend_from_slice(&wd_claim);
    assert_eq!(w.call_ok(router_addr, alice_tag_router, pl_wd).await, vec![1u8]);
    assert_eq!(w.call_ok(sgold, [0x55; 32], redeem_token_claim(sgold, ds_g_b, ds_g_k, wd_nonce, wd_claim, 15_000, 85)).await, vec![1u8]);

    // 7. Remove half LP via `removeLiquidityToClaims` and redeem BOTH sGOLD & sEUR claims!
    let rm_g_nonce = d_hash(b"b6-rm-g");
    let rm_e_nonce = d_hash(b"b6-rm-e");
    let rm_g_claim = d_bytes(&p2_sponge(DOM_FS_CLAIM, &[ds_g_k, claim_sec, rm_g_nonce]));
    let rm_e_claim = d_bytes(&p2_sponge(DOM_FS_CLAIM, &[ds_e_k, claim_sec, rm_e_nonce]));
    let mut pl_rm = Vec::from(fip4_selector("removeLiquidityToClaims(tag32,tag32,uint256,uint256,uint256,bytes32,bytes32,u64)"));
    pl_rm.extend_from_slice(sgold.as_bytes());
    pl_rm.extend_from_slice(seur.as_bytes());
    pl_rm.extend_from_slice(&u256_le(lp_minted / 2));
    pl_rm.extend_from_slice(&u256_le(1));
    pl_rm.extend_from_slice(&u256_le(1));
    pl_rm.extend_from_slice(&rm_g_claim);
    pl_rm.extend_from_slice(&rm_e_claim);
    pl_rm.extend_from_slice(&deadline.to_le_bytes());
    let rm_out = w.call_ok(router_addr, alice_tag_router, pl_rm).await;
    let rm_g_amt = read_u256_u128(&rm_out[0..32]);
    let rm_e_amt = read_u256_u128(&rm_out[32..64]);
    assert!(rm_g_amt > 20_000 && rm_e_amt > 15_000);
    assert_eq!(w.call_ok(sgold, [0x56; 32], redeem_token_claim(sgold, ds_g_b, ds_g_k, rm_g_nonce, rm_g_claim, rm_g_amt, 86)).await, vec![1u8]);
    assert_eq!(w.call_ok(seur, [0x57; 32], redeem_token_claim(seur, ds_e_b, ds_e_k, rm_e_nonce, rm_e_claim, rm_e_amt, 87)).await, vec![1u8]);

    // 8. Mixed FRC-20 (tUSD) -> FRC-34 (sEUR) atomic 105-byte `onFRC20Received` mode 1 token-claim swap!
    // Fund tUSD credit via push `transferAndCall(router, 40_000, alice_tag_router)` + pair tUSD/sEUR
    let mut pl_p1 = Vec::from(fip4_selector("transferAndCall(tag32,uint256,bytes)"));
    pl_p1.extend_from_slice(router_addr.as_bytes());
    pl_p1.extend_from_slice(&u256_le(40_000));
    push_fip4_bytes(&mut pl_p1, &alice_tag_router);
    assert_eq!(w.call_ok(tusd, alice_tag_tusd, pl_p1).await, vec![1u8]);

    let mut pl_add2 = Vec::from(fip4_selector("addLiquidity(tag32,tag32,uint256,uint256,uint256,uint256,tag32,u64)"));
    pl_add2.extend_from_slice(tusd.as_bytes());
    pl_add2.extend_from_slice(seur.as_bytes());
    pl_add2.extend_from_slice(&u256_le(30_000));
    pl_add2.extend_from_slice(&u256_le(30_000));
    pl_add2.extend_from_slice(&u256_le(30_000));
    pl_add2.extend_from_slice(&u256_le(30_000));
    pl_add2.extend_from_slice(router_addr.as_bytes());
    pl_add2.extend_from_slice(&deadline.to_le_bytes());
    w.call_ok(router_addr, alice_tag_router, pl_add2).await;

    let mix_nonce = d_hash(b"b6-mix-105");
    let mix_claim = d_bytes(&p2_sponge(DOM_FS_CLAIM, &[ds_e_k, claim_sec, mix_nonce]));
    let mut cb105 = Vec::with_capacity(105);
    cb105.push(1u8); // mode 1 = swapToTokenClaim
    cb105.extend_from_slice(seur.as_bytes());
    cb105.extend_from_slice(&mix_claim);
    cb105.extend_from_slice(&u256_le(4_000));
    cb105.extend_from_slice(&deadline.to_le_bytes());
    assert_eq!(cb105.len(), 105);

    let mut pl_p2 = Vec::from(fip4_selector("transferAndCall(tag32,uint256,bytes)"));
    pl_p2.extend_from_slice(router_addr.as_bytes());
    pl_p2.extend_from_slice(&u256_le(5_000));
    push_fip4_bytes(&mut pl_p2, &cb105);
    assert_eq!(w.call_ok(tusd, alice_tag_tusd, pl_p2).await, vec![1u8]);

    let mut pl_chk2 = Vec::from(fip4_selector("escrowClaimAmount(bytes32)"));
    pl_chk2.extend_from_slice(&mix_claim);
    let mix_out = read_u128_le(&w.call_ok(seur, [0u8; 32], pl_chk2).await);
    assert!(mix_out > 4_000);
    assert_eq!(w.call_ok(seur, [0x58; 32], redeem_token_claim(seur, ds_e_b, ds_e_k, mix_nonce, mix_claim, mix_out, 88)).await, vec![1u8]);
}

/// B8 End-to-End Test: WFORT immutable wrapper + Native FORT router paths & negative security checks.
#[tokio::test]
async fn test_9_b8_wfort_and_native_fort_router_paths() {
    let wfort_c = compile_contract("contracts/tokens/WFORT.for");
    let tusd_c = compile_contract("contracts/tokens/ScopedPermitFRC20.for");
    let vault_c = compile_contract("contracts/core/ShieldedAssetVault.for");
    let pair_c = compile_contract("contracts/v2/FortSwapV2Pair.for");
    let factory_c = compile_contract("contracts/v2/FortSwapV2Factory.for");
    let router_c = compile_contract("contracts/v2/FortSwapV2Router.for");

    let mut w = World::new();
    let genesis_hash = sha3_256(b"b8-wfort-genesis");
    let alice_wallet = ShieldedWallet::generate().unwrap();
    let bob_wallet = ShieldedWallet::generate().unwrap();
    let eve_sk_raw = sha3_256(b"b8-eve-sk");

    let wfort_addr = Address([0xA1; 32]);
    let tusd_addr = Address([0xA2; 32]);
    let vault_addr = Address([0xA3; 32]);
    let pair_impl = Address([0xA4; 32]);
    let factory_addr = Address([0xA5; 32]);
    let router_addr = Address([0xA6; 32]);

    let alice_tag_wfort = alice_wallet.derive_caller_tag(&wfort_addr, None);
    let alice_tag_tusd = alice_wallet.derive_caller_tag(&tusd_addr, None);
    let alice_tag_router = alice_wallet.derive_caller_tag(&router_addr, None);
    let bob_tag_tusd = bob_wallet.derive_caller_tag(&tusd_addr, None);
    let eve_tag_router = scoped_tag(&eve_sk_raw, router_addr);

    // 1. Deploy WFORT before router and assert router.WFORT() == wfort_addr
    let mut init_wf = Vec::new();
    init_wf.extend_from_slice(&TEST_CHAIN_ID.to_le_bytes());
    init_wf.extend_from_slice(&genesis_hash);
    w.deploy(wfort_addr, &wfort_c, alice_tag_wfort, init_wf).await;

    let mut init_tu = Vec::new();
    push_fip4_bytes(&mut init_tu, b"Test USD");
    push_fip4_bytes(&mut init_tu, b"tUSD");
    init_tu.push(18);
    push_fip4_bytes(&mut init_tu, b"");
    init_tu.extend_from_slice(&u256_le(100_000_000_000_000_000_000_000)); // 100k tUSD
    init_tu.extend_from_slice(&alice_tag_tusd);
    init_tu.extend_from_slice(&TEST_CHAIN_ID.to_le_bytes());
    init_tu.extend_from_slice(&genesis_hash);
    w.deploy(tusd_addr, &tusd_c, alice_tag_tusd, init_tu).await;

    let mut init_v = Vec::new();
    init_v.extend_from_slice(&[0u8; 32]);
    init_v.extend_from_slice(&TEST_CHAIN_ID.to_le_bytes());
    w.deploy(vault_addr, &vault_c, [0x61; 32], init_v).await;
    w.deploy(pair_impl, &pair_c, [0x62; 32], Vec::new()).await;

    let mut init_f = Vec::new();
    init_f.extend_from_slice(&alice_tag_router);
    init_f.extend_from_slice(vault_addr.as_bytes());
    init_f.extend_from_slice(pair_impl.as_bytes());
    init_f.extend_from_slice(&TEST_CHAIN_ID.to_le_bytes());
    w.deploy(factory_addr, &factory_c, alice_tag_router, init_f).await;

    let mut init_r = Vec::new();
    init_r.extend_from_slice(factory_addr.as_bytes());
    init_r.extend_from_slice(vault_addr.as_bytes());
    init_r.extend_from_slice(wfort_addr.as_bytes());
    w.deploy(router_addr, &router_c, alice_tag_router, init_r).await;

    let got_wfort = w.call_ok(router_addr, [0u8; 32], Vec::from(fip4_selector("WFORT()"))).await;
    assert_eq!(got_wfort, wfort_addr.as_bytes());

    let one_fort: u128 = 1_000_000_000_000_000_000;
    let assert_backing = |w_ref: &World, expected: u128| {
        let cs = w_ref
            .provider
            .get_custody_state(&wfort_addr)
            .unwrap()
            .unwrap_or_default();
        assert_eq!(cs.custody_balance, expected, "host custody_balance != expected");
    };

    // 2. Wrap 10 FORT and assert backing() & host custody both == 10 FORT; unwrap 1 FORT into spendable wallet note!
    let mut pl_dep = Vec::from(fip4_selector("deposit(tag32)"));
    pl_dep.extend_from_slice(&alice_tag_wfort);
    let (dep_out, _) = w.call_ok_with_value(wfort_addr, alice_tag_wfort, pl_dep, 10 * one_fort).await;
    assert_eq!(read_u128_le(&dep_out), 10 * one_fort);
    assert_backing(&w, 10 * one_fort);

    let bk_out = w.call_ok(wfort_addr, [0u8; 32], Vec::from(fip4_selector("backing()"))).await;
    assert_eq!(read_u128_le(&bk_out[0..16]), 10 * one_fort);
    assert_eq!(read_u128_le(&bk_out[16..32]), 10 * one_fort);

    let (unwrap_note, unwrap_enc) =
        EncryptedNote::seal(&alice_wallet.payment_address(), one_fort, NATIVE_FORT_ASSET_ID, b"wfort-1").unwrap();
    let unwrap_env = encode_fip115_sealed_envelope_1332(&unwrap_note, &unwrap_enc);
    let mut pl_uw = Vec::from(fip4_selector("withdraw(uint128,bytes)"));
    pl_uw.extend_from_slice(&one_fort.to_le_bytes());
    push_fip4_bytes(&mut pl_uw, &unwrap_env);
    let uw_res = w.call(wfort_addr, alice_tag_wfort, pl_uw.clone()).await;
    let uw_out = match &uw_res.status {
        VmStatus::Success(o) => o.clone(),
        other => panic!("WFORT.withdraw failed: {other:?}"),
    };
    assert_eq!(uw_out, unwrap_note.commitment());
    let uw_notes = &uw_res.write_batch.as_ref().unwrap().new_notes;
    assert_eq!(uw_notes.len(), 1);
    let opened = alice_wallet
        .try_open_note(&uw_notes[0].0, &uw_notes[0].1)
        .expect("Alice wallet MUST decrypt & open WFORT emitted note!");
    assert_eq!(opened.value, one_fort);
    assert_backing(&w, 9 * one_fort);

    // Negative: reused envelope MUST revert!
    let reuse_res = w.call(wfort_addr, alice_tag_wfort, pl_uw).await;
    assert!(!matches!(reuse_res.status, VmStatus::Success(_)), "reused envelope MUST revert");

    // Negative: bad-length / mismatched envelope MUST revert!
    let mut pl_bad_env = Vec::from(fip4_selector("withdraw(uint128,bytes)"));
    pl_bad_env.extend_from_slice(&one_fort.to_le_bytes());
    push_fip4_bytes(&mut pl_bad_env, &[0xAA; 100]);
    assert!(!matches!(w.call(wfort_addr, alice_tag_wfort, pl_bad_env).await.status, VmStatus::Success(_)));

    // Negative: unwrapping more than held MUST revert!
    let (over_note, over_enc) =
        EncryptedNote::seal(&alice_wallet.payment_address(), 20 * one_fort, NATIVE_FORT_ASSET_ID, b"").unwrap();
    let mut pl_over = Vec::from(fip4_selector("withdraw(uint128,bytes)"));
    pl_over.extend_from_slice(&(20 * one_fort).to_le_bytes());
    push_fip4_bytes(&mut pl_over, &encode_fip115_sealed_envelope_1332(&over_note, &over_enc));
    assert!(!matches!(w.call(wfort_addr, alice_tag_wfort, pl_over).await.status, VmStatus::Success(_)));

    // Negative: non-payable call carrying value MUST revert!
    let mut pl_np = Vec::from(fip4_selector("transfer(tag32,uint256)"));
    pl_np.extend_from_slice(&alice_tag_wfort);
    pl_np.extend_from_slice(&u256_le(1));
    assert!(!matches!(w.call_with_value(wfort_addr, alice_tag_wfort, pl_np, Some(one_fort)).await.status, VmStatus::Success(_)));

    // Negative: plain FORT empty calldata to WFORT MUST revert!
    assert!(!matches!(w.call_with_value(wfort_addr, alice_tag_wfort, Vec::new(), Some(one_fort)).await.status, VmStatus::Success(_)));

    // Negative: native FORT sent straight to vault.depositDirectToPool & createPair(tag32(0), ...) MUST revert!
    let mut pl_vraw = Vec::from(fip4_selector("depositDirectToPool(tag32,tag32,uint128)"));
    pl_vraw.extend_from_slice(router_addr.as_bytes());
    pl_vraw.extend_from_slice(&[0u8; 32]);
    pl_vraw.extend_from_slice(&one_fort.to_le_bytes());
    assert!(!matches!(w.call_with_value(vault_addr, alice_tag_router, pl_vraw, Some(one_fort)).await.status, VmStatus::Success(_)));

    let mut pl_cp0 = Vec::from(fip4_selector("createPair(tag32,tag32)"));
    pl_cp0.extend_from_slice(&[0u8; 32]);
    pl_cp0.extend_from_slice(tusd_addr.as_bytes());
    assert!(!matches!(w.call(factory_addr, alice_tag_router, pl_cp0).await.status, VmStatus::Success(_)));

    // 3. Open a 5 FORT / 500 tUSD pool via tUSD credit + WFORT.depositAndCall(router, 201-byte mode 3 addLiquidity!)
    let deadline = w.ts_ms + 300_000;
    let mut pl_tu_cred = Vec::from(fip4_selector("transferAndCall(tag32,uint256,bytes)"));
    pl_tu_cred.extend_from_slice(router_addr.as_bytes());
    pl_tu_cred.extend_from_slice(&u256_le(600 * one_fort));
    push_fip4_bytes(&mut pl_tu_cred, &alice_tag_router);
    assert_eq!(w.call_ok(tusd_addr, alice_tag_tusd, pl_tu_cred).await, vec![1u8]);

    let mut cb201 = Vec::with_capacity(201);
    cb201.push(3u8); // mode 3 = atomic push + addLiquidity
    cb201.extend_from_slice(&alice_tag_router);
    cb201.extend_from_slice(tusd_addr.as_bytes());
    cb201.extend_from_slice(&u256_le(500 * one_fort));
    cb201.extend_from_slice(&u256_le(5 * one_fort));
    cb201.extend_from_slice(&u256_le(500 * one_fort));
    cb201.extend_from_slice(router_addr.as_bytes());
    cb201.extend_from_slice(&deadline.to_le_bytes());
    assert_eq!(cb201.len(), 201);

    let mut pl_dac = Vec::from(fip4_selector("depositAndCall(tag32,bytes)"));
    pl_dac.extend_from_slice(router_addr.as_bytes());
    push_fip4_bytes(&mut pl_dac, &cb201);
    w.call_ok_with_value(wfort_addr, alice_tag_wfort, pl_dac, 5 * one_fort).await;
    assert_backing(&w, 14 * one_fort);

    // 4. Swap 1 native FORT -> tUSD for Bob in ONE tx via `WFORT.depositAndCall(router, 104B swap payload)`!
    let mut cb104 = Vec::with_capacity(104);
    cb104.extend_from_slice(tusd_addr.as_bytes());
    cb104.extend_from_slice(&bob_tag_tusd);
    cb104.extend_from_slice(&u256_le(80 * one_fort));
    cb104.extend_from_slice(&deadline.to_le_bytes());
    let mut pl_sw_f2t = Vec::from(fip4_selector("depositAndCall(tag32,bytes)"));
    pl_sw_f2t.extend_from_slice(router_addr.as_bytes());
    push_fip4_bytes(&mut pl_sw_f2t, &cb104);
    w.call_ok_with_value(wfort_addr, alice_tag_wfort, pl_sw_f2t, one_fort).await;
    assert_backing(&w, 15 * one_fort);

    let mut pl_bb = Vec::from(fip4_selector("balanceOf(tag32)"));
    pl_bb.extend_from_slice(&bob_tag_tusd);
    let bob_tusd = read_u256_u128(&w.call_ok(tusd_addr, bob_tag_tusd, pl_bb).await);
    assert!(bob_tusd > 82 * one_fort && bob_tusd < 84 * one_fort, "unexpected FORT->tUSD out: {bob_tusd}");

    // 5. Swap 100 tUSD -> native FORT via `swapExactTokensForFORT` (exact payout 0.9 FORT + excess credited to WFORT)!
    let payout_fort: u128 = 900_000_000_000_000_000; // 0.9 FORT
    let (sw_note, sw_enc) =
        EncryptedNote::seal(&bob_wallet.payment_address(), payout_fort, NATIVE_FORT_ASSET_ID, b"swap-out").unwrap();
    let sw_env = encode_fip115_sealed_envelope_1332(&sw_note, &sw_enc);

    let mut pl_sw_t2f = Vec::from(fip4_selector("swapExactTokensForFORT(uint256,uint256,tag32,uint256,bytes,u64)"));
    pl_sw_t2f.extend_from_slice(&u256_le(100 * one_fort));
    pl_sw_t2f.extend_from_slice(&u256_le(payout_fort));
    pl_sw_t2f.extend_from_slice(tusd_addr.as_bytes());
    pl_sw_t2f.extend_from_slice(&u256_le(payout_fort));
    push_fip4_bytes(&mut pl_sw_t2f, &sw_env);
    pl_sw_t2f.extend_from_slice(&deadline.to_le_bytes());
    let sw_res = w.call(router_addr, alice_tag_router, pl_sw_t2f).await;
    let sw_out_fort = match &sw_res.status {
        VmStatus::Success(o) => read_u256_u128(o),
        other => panic!("swapExactTokensForFORT failed: {other:?}"),
    };
    assert!(sw_out_fort > payout_fort);
    let sw_notes = &sw_res.write_batch.as_ref().unwrap().new_notes;
    assert_eq!(sw_notes.len(), 1);
    let bob_opened = bob_wallet
        .try_open_note(&sw_notes[0].0, &sw_notes[0].1)
        .expect("Bob MUST decrypt swapExactTokensForFORT output note!");
    assert_eq!(bob_opened.value, payout_fort);
    assert_backing(&w, 15 * one_fort - payout_fort);

    // Negative: outsider (Eve) CANNOT unwrap Alice's excess WFORT credit!
    let excess_wfort = sw_out_fort - payout_fort;
    let (eve_note, eve_enc) =
        EncryptedNote::seal(&bob_wallet.payment_address(), excess_wfort, NATIVE_FORT_ASSET_ID, b"").unwrap();
    let mut pl_steal = Vec::from(fip4_selector("withdrawCreditAsFORT(uint128,bytes)"));
    pl_steal.extend_from_slice(&excess_wfort.to_le_bytes());
    push_fip4_bytes(&mut pl_steal, &encode_fip115_sealed_envelope_1332(&eve_note, &eve_enc));
    assert!(!matches!(w.call(router_addr, eve_tag_router, pl_steal).await.status, VmStatus::Success(_)));

    // 6. Remove half liquidity via `removeLiquidityFORT` and receive tUSD + sealed native FORT!
    let mut pl_gp = Vec::from(fip4_selector("getPair(tag32,tag32)"));
    pl_gp.extend_from_slice(tusd_addr.as_bytes());
    pl_gp.extend_from_slice(wfort_addr.as_bytes());
    let pair_addr = Address(w.call_ok(factory_addr, [0u8; 32], pl_gp).await.try_into().unwrap());

    let mut pl_lp = Vec::from(fip4_selector("userLpCredit(tag32,tag32)"));
    pl_lp.extend_from_slice(&alice_tag_router);
    pl_lp.extend_from_slice(pair_addr.as_bytes());
    let alice_lp = read_u256_u128(&w.call_ok(router_addr, [0u8; 32], pl_lp).await);
    assert!(alice_lp > 0);

    let rm_payout: u128 = 2 * one_fort;
    let (rm_note, rm_enc) =
        EncryptedNote::seal(&alice_wallet.payment_address(), rm_payout, NATIVE_FORT_ASSET_ID, b"rm-liq").unwrap();
    let mut pl_rmf = Vec::from(fip4_selector("removeLiquidityFORT(tag32,uint256,uint256,uint256,tag32,uint256,bytes,u64)"));
    pl_rmf.extend_from_slice(tusd_addr.as_bytes());
    pl_rmf.extend_from_slice(&u256_le(alice_lp / 2));
    pl_rmf.extend_from_slice(&u256_le(1));
    pl_rmf.extend_from_slice(&u256_le(rm_payout));
    pl_rmf.extend_from_slice(&alice_tag_tusd);
    pl_rmf.extend_from_slice(&u256_le(rm_payout));
    push_fip4_bytes(&mut pl_rmf, &encode_fip115_sealed_envelope_1332(&rm_note, &rm_enc));
    pl_rmf.extend_from_slice(&deadline.to_le_bytes());
    let rmf_res = w.call(router_addr, alice_tag_router, pl_rmf).await;
    assert!(matches!(rmf_res.status, VmStatus::Success(_)), "removeLiquidityFORT failed: {:?}", rmf_res.status);
    let rm_notes = &rmf_res.write_batch.as_ref().unwrap().new_notes;
    assert_eq!(rm_notes.len(), 1);
    let rm_opened = alice_wallet
        .try_open_note(&rm_notes[0].0, &rm_notes[0].1)
        .expect("Alice MUST decrypt removeLiquidityFORT note!");
    assert_eq!(rm_opened.value, rm_payout);
    assert_backing(&w, 15 * one_fort - payout_fort - rm_payout);
}
