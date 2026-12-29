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
    compile_l2_program, fip4_selector, hash_bytes_to_koala_bytes32, koala_digest_to_bytes32,
    koala_empty_subtree_hashes, koala_merkle_hash_bytes32_strict, sha3_256, Address,
    Fip114L2Witness, DOM_FRC34_ENTRY, DOM_FRC34_MAP, DOM_FRC34_MINT_NF, DOM_FRC34_NF,
    DOM_FRC34_OWNER, DOM_SPEND_PK, INIT_SELECTOR, KOALA_TREE_DEPTH,
};
use fort_state::{
    AccessScope, Account, MemoryStateProvider, StateProvider, StateSnapshot, StateWriteBatch,
};
use fort_vm::{ChainCallContext, FortVm, VmExecutionResult, VmStatus, MAX_DEPLOY_CODE_BYTES};
use fort_zk::koala::{
    bytes32_to_koala_hashed, bytes32_to_koala_strict, limbs5_pad8, p2_sponge, u128_to_limbs5,
    KoalaDigest,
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
        self.height += 1;
        self.ts_ms += 1_000;
        let acct = self
            .provider
            .get_account(&addr)
            .unwrap()
            .unwrap_or_else(|| panic!("contract not deployed at {addr:?}"));
        let code_hash = acct.code_hash.expect("no code_hash");
        let comp = self.provider.get_code(&code_hash).unwrap().expect("no code");
        let ctx = ChainCallContext {
            block_height: self.height,
            block_timestamp: self.ts_ms,
            tx_hash: sha3_256(&self.height.to_le_bytes()),
            caller_tag: caller,
            contract_address: addr,
            attached_value_commitment: [0u8; 32],
            disclosed_value: None,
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

/// Helper: deposit `escrow_amount` from FRC-34 note `leaf_idx` into `target_contract`'s escrow balance!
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
        "shieldedDepositToEscrow(tag32,bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,uint128,bytes32,bytes,bytes)",
    ));
    pl.extend_from_slice(target_contract.as_bytes());
    pl.extend_from_slice(&target_hash_b);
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

/// Helper: shield `amount` of `asset` into `ShieldedAssetVault` (leaf 0 holds full `amount`, leaf 1 holds 0).
async fn vault_shield_deposit(
    w: &mut World,
    vault_addr: Address,
    vault_compiled: &CompileOutput,
    vtree: &mut ClientShieldedTree,
    caller: [u8; 32],
    asset: Address,
    owner_pk: KoalaDigest,
    amount: u128,
    tag: &[u8],
) -> (usize, KoalaDigest, KoalaDigest) {
    let (ds_b, ds_k) = compute_domain_sep(vault_addr, TEST_CHAIN_ID);
    let (ah_b, ah_k) = k_hash(asset.as_bytes());
    let tw0 = d_hash(&[tag, b"-tw0"].concat());
    let st0 = p2_sponge(DOM_FRC34_OWNER, &[owner_pk, tw0]);
    let bl0 = d_hash(&[tag, b"-bl0"].concat());
    let cm0 = p2_sponge(DOM_FS_NOTE, &[ds_k, ah_k, st0, limbs5_pad8(u128_to_limbs5(amount)), bl0]);

    let st1 = d_hash(&[tag, b"-st1"].concat());
    let bl1 = d_hash(&[tag, b"-bl1"].concat());
    let cm1 = p2_sponge(DOM_FS_NOTE, &[ds_k, ah_k, st1, limbs5_pad8(u128_to_limbs5(0)), bl1]);

    let enc = b"vault-dep".to_vec();
    let (aux_b, _) = k_hash(&enc);

    let circ = circuit_by_name(vault_compiled, "shieldDeposit");
    let proof = prove_circuit(
        circ,
        vault_addr,
        &HashMap::from([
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
            ("outCm0", d_bytes(&cm0)),
            ("outCm1", d_bytes(&cm1)),
            ("auxHash", aux_b),
        ]),
        &HashMap::from([("amount", amount)]),
        &HashMap::new(),
        13,
    );

    let mut pl = Vec::from(fip4_selector(
        "shieldDeposit(tag32,bytes32,bytes32,uint128,bytes32,bytes32,bytes32,bytes,bytes)",
    ));
    pl.extend_from_slice(asset.as_bytes());
    pl.extend_from_slice(&ah_b);
    pl.extend_from_slice(&ds_b);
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

    let alice_tag = [0x11u8; 32];
    let bob_tag = [0x22u8; 32];
    let minter_sk = d_hash(b"minter-sk");
    let minter_comm = p2_sponge(DOM_SPEND_PK, &[minter_sk]);
    let steward_sk = d_hash(b"steward-sk");
    let steward_comm = p2_sponge(DOM_SPEND_PK, &[steward_sk]);
    let alice_sk = d_hash(b"alice-sk");
    let alice_pk = p2_sponge(DOM_SPEND_PK, &[alice_sk]);

    let token_a = Address([0x10u8; 32]); // FRC-20
    let token_b = Address([0x20u8; 32]); // FRC-34 Escrow
    let token_c = Address([0x30u8; 32]); // Legacy unmodified FRC-34
    let vault_addr = Address([0x40u8; 32]);

    // Deploy FRC-20 TokenA
    let mut init_a = Vec::new();
    push_fip4_bytes(&mut init_a, b"TokenA");
    push_fip4_bytes(&mut init_a, b"TKA");
    init_a.push(18);
    push_fip4_bytes(&mut init_a, b"https://fortitude.grexie.com/tka.svg");
    init_a.extend_from_slice(&u256_le(1_000_000));
    init_a.extend_from_slice(&alice_tag);
    w.deploy(token_a, &frc20_c, alice_tag, init_a).await;

    // Deploy ShieldedFRC34Token TokenB (FRC-34 + IFRC34Escrow)
    let mut init_b = Vec::new();
    push_fip4_bytes(&mut init_b, b"ShieldedB");
    push_fip4_bytes(&mut init_b, b"sTKB");
    init_b.push(18);
    push_fip4_bytes(&mut init_b, b"https://fortitude.grexie.com/stkb.svg");
    init_b.extend_from_slice(&d_bytes(&minter_comm));
    init_b.extend_from_slice(&1_000_000u128.to_le_bytes());
    init_b.extend_from_slice(&TEST_CHAIN_ID.to_le_bytes());
    w.deploy(token_b, &frc34_escrow_c, alice_tag, init_b.clone()).await;

    // Deploy Legacy unmodified FRC34 TokenC
    w.deploy(token_c, &frc34_legacy_c, alice_tag, init_b).await;

    // Deploy ShieldedAssetVault
    let mut init_v = Vec::new();
    init_v.extend_from_slice(&d_bytes(&steward_comm));
    init_v.extend_from_slice(&TEST_CHAIN_ID.to_le_bytes());
    w.deploy(vault_addr, &vault_c, alice_tag, init_v).await;

    // Verify automatic FRC-165 asset classification for all 4 kinds!
    for (asset, expected_kind) in [
        (Address::ZERO, 0u8), // KIND_NATIVE_FORT
        (token_a, 1u8),       // KIND_FRC20
        (token_b, 2u8),       // KIND_FRC34_ESCROW
        (token_c, 3u8),       // KIND_FRC34_LEGACY
    ] {
        let mut pl = Vec::from(fip4_selector("assetKind(tag32)"));
        pl.extend_from_slice(asset.as_bytes());
        let out = w.call_ok(vault_addr, alice_tag, pl).await;
        assert_eq!(out, vec![expected_kind], "wrong assetKind for {asset:?}");
    }

    // 1. FRC-20 round-trip: approve -> shieldDeposit -> shieldedWithdraw to fresh bob_tag
    let mut pl_app = Vec::from(fip4_selector("approve(tag32,uint256)"));
    pl_app.extend_from_slice(vault_addr.as_bytes());
    pl_app.extend_from_slice(&u256_le(50_000));
    w.call_ok(token_a, alice_tag, pl_app).await;

    let mut vtree = ClientShieldedTree::new();
    let (a_idx, a_tw, a_bl) = vault_shield_deposit(
        &mut w, vault_addr, &vault_c, &mut vtree, alice_tag, token_a, alice_pk, 50_000, b"dep-a",
    ).await;

    // Withdraw 20_000 TokenA anonymously to fresh bob_tag (30_000 change stays shielded!)
    let (vds_b, vds_k) = compute_domain_sep(vault_addr, TEST_CHAIN_ID);
    let (aha_b, aha_k) = k_hash(token_a.as_bytes());
    let (rec_h, _) = k_hash(&bob_tag);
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
    pl_w.extend_from_slice(&bob_tag);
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
    w.call_ok(vault_addr, [0x55; 32], pl_w).await;
    vtree.insert(d_bytes(&ch_cm));

    let mut pl_bal = Vec::from(fip4_selector("balanceOf(tag32)"));
    pl_bal.extend_from_slice(&bob_tag);
    assert_eq!(read_u256_u128(&w.call_ok(token_a, alice_tag, pl_bal).await), 20_000);

    // 2. FRC-34 Escrow round-trip: shieldedMint -> shieldedDepositToEscrow(vault) -> vault.shieldDeposit -> vault.shieldedWithdraw -> tokenB.shieldedClaimFromEscrow!
    let mut btree = ClientShieldedTree::new();
    let (b_idx, b_tw, b_map, b_slot, b_bl) = frc34_mint(
        &mut w, token_b, &frc34_escrow_c, &mut btree, minter_sk, alice_pk, 100_000, b"mint-b",
    ).await;
    frc34_deposit_to_escrow(
        &mut w, token_b, &frc34_escrow_c, &mut btree, alice_sk, b_idx, 100_000, b_tw, b_map, b_slot, b_bl,
        vault_addr, 60_000, b"esc-b",
    ).await;
    let (vb_idx, vb_tw, vb_bl) = vault_shield_deposit(
        &mut w, vault_addr, &vault_c, &mut vtree, [0x66; 32], token_b, alice_pk, 60_000, b"vdep-b",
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
    let c_root = w.call_ok(token_c, alice_tag, Vec::from(fip4_selector("merkleRoot()"))).await;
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

    let alice_tag = [0x11u8; 32];
    let minter_sk = d_hash(b"v2-minter");
    let minter_comm = p2_sponge(DOM_SPEND_PK, &[minter_sk]);
    let alice_sk = d_hash(b"v2-alice");
    let alice_pk = p2_sponge(DOM_SPEND_PK, &[alice_sk]);

    let token_a = Address([0x10u8; 32]); // FRC-20
    let token_b = Address([0x20u8; 32]); // FRC-34 Escrow (token_a < token_b)
    let vault_addr = Address([0x40u8; 32]);
    let pair_impl = Address([0x50u8; 32]);
    let factory_addr = Address([0x51u8; 32]);

    // Deploy TokenA, TokenB, Vault, PairImpl, V2Factory
    let mut init_a = Vec::new();
    push_fip4_bytes(&mut init_a, b"USDx");
    push_fip4_bytes(&mut init_a, b"USDX");
    init_a.push(18);
    push_fip4_bytes(&mut init_a, b"https://fortitude.grexie.com/u.svg");
    init_a.extend_from_slice(&u256_le(10_000_000));
    init_a.extend_from_slice(&alice_tag);
    w.deploy(token_a, &frc20_c, alice_tag, init_a).await;

    let mut init_b = Vec::new();
    push_fip4_bytes(&mut init_b, b"sFORT");
    push_fip4_bytes(&mut init_b, b"sFORT");
    init_b.push(18);
    push_fip4_bytes(&mut init_b, b"https://fortitude.grexie.com/s.svg");
    init_b.extend_from_slice(&d_bytes(&minter_comm));
    init_b.extend_from_slice(&10_000_000u128.to_le_bytes());
    init_b.extend_from_slice(&TEST_CHAIN_ID.to_le_bytes());
    w.deploy(token_b, &frc34_c, alice_tag, init_b).await;

    let mut init_v = Vec::new();
    init_v.extend_from_slice(&[0u8; 32]);
    init_v.extend_from_slice(&TEST_CHAIN_ID.to_le_bytes());
    w.deploy(vault_addr, &vault_c, alice_tag, init_v).await;

    let mut init_pi = Vec::new();
    init_pi.extend_from_slice(vault_addr.as_bytes());
    init_pi.extend_from_slice(&[0u8; 32]);
    init_pi.extend_from_slice(&[0u8; 32]);
    init_pi.extend_from_slice(&TEST_CHAIN_ID.to_le_bytes());
    w.deploy(pair_impl, &v2_pair_c, alice_tag, init_pi).await;

    let mut init_f = Vec::new();
    init_f.extend_from_slice(&alice_tag);
    init_f.extend_from_slice(vault_addr.as_bytes());
    init_f.extend_from_slice(pair_impl.as_bytes());
    init_f.extend_from_slice(&TEST_CHAIN_ID.to_le_bytes());
    w.deploy(factory_addr, &v2_factory_c, alice_tag, init_f).await;

    // 1. Create mixed FRC-20 / FRC-34 V2 Pair via FORTCLN1 cloneContract!
    let mut pl_cp = Vec::from(fip4_selector("createPair(tag32,tag32)"));
    pl_cp.extend_from_slice(token_b.as_bytes()); // intentionally unsorted to test canonical sort
    pl_cp.extend_from_slice(token_a.as_bytes());
    let pair_bytes = w.call_ok(factory_addr, alice_tag, pl_cp).await;
    let pair_addr = Address(pair_bytes.try_into().unwrap());

    // 2. Shield 500_000 TokenA (FRC-20) & 500_000 TokenB (FRC-34) into Vault, then fund pair anonymously!
    let mut pl_app = Vec::from(fip4_selector("approve(tag32,uint256)"));
    pl_app.extend_from_slice(vault_addr.as_bytes());
    pl_app.extend_from_slice(&u256_le(500_000));
    w.call_ok(token_a, alice_tag, pl_app).await;

    let mut vtree = ClientShieldedTree::new();
    let (va_idx, va_tw, va_bl) = vault_shield_deposit(
        &mut w, vault_addr, &vault_c, &mut vtree, alice_tag, token_a, alice_pk, 500_000, b"v2-a",
    ).await;

    let mut btree = ClientShieldedTree::new();
    let (bm_idx, bm_tw, bm_m, bm_s, bm_bl) = frc34_mint(
        &mut w, token_b, &frc34_c, &mut btree, minter_sk, alice_pk, 500_000, b"v2-mb",
    ).await;
    frc34_deposit_to_escrow(
        &mut w, token_b, &frc34_c, &mut btree, alice_sk, bm_idx, 500_000, bm_tw, bm_m, bm_s, bm_bl,
        vault_addr, 500_000, b"v2-eb",
    ).await;
    let (vb_idx, vb_tw, vb_bl) = vault_shield_deposit(
        &mut w, vault_addr, &vault_c, &mut vtree, alice_tag, token_b, alice_pk, 500_000, b"v2-b",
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

    let alice_tag = [0x11u8; 32];
    let minter_sk = d_hash(b"v3-minter");
    let minter_comm = p2_sponge(DOM_SPEND_PK, &[minter_sk]);
    let alice_sk = d_hash(b"v3-alice");
    let alice_pk = p2_sponge(DOM_SPEND_PK, &[alice_sk]);

    let token_a = Address([0x10u8; 32]);
    let token_b = Address([0x20u8; 32]);
    let vault_addr = Address([0x40u8; 32]);
    let pool_impl = Address([0x60u8; 32]);
    let factory_addr = Address([0x61u8; 32]);
    let pm_addr = Address([0x62u8; 32]);

    let mut init_a = Vec::new();
    push_fip4_bytes(&mut init_a, b"TokenA");
    push_fip4_bytes(&mut init_a, b"TKA");
    init_a.push(18);
    push_fip4_bytes(&mut init_a, b"https://fortitude.grexie.com/a.svg");
    init_a.extend_from_slice(&u256_le(100_000_000));
    init_a.extend_from_slice(&alice_tag);
    w.deploy(token_a, &frc20_c, alice_tag, init_a).await;

    let mut init_b = Vec::new();
    push_fip4_bytes(&mut init_b, b"ShieldedB");
    push_fip4_bytes(&mut init_b, b"sTKB");
    init_b.push(18);
    push_fip4_bytes(&mut init_b, b"https://fortitude.grexie.com/b.svg");
    init_b.extend_from_slice(&d_bytes(&minter_comm));
    init_b.extend_from_slice(&100_000_000u128.to_le_bytes());
    init_b.extend_from_slice(&TEST_CHAIN_ID.to_le_bytes());
    w.deploy(token_b, &frc34_c, alice_tag, init_b).await;

    let mut init_v = Vec::new();
    init_v.extend_from_slice(&[0u8; 32]);
    init_v.extend_from_slice(&TEST_CHAIN_ID.to_le_bytes());
    w.deploy(vault_addr, &vault_c, alice_tag, init_v).await;

    let mut init_pi = Vec::new();
    init_pi.extend_from_slice(vault_addr.as_bytes());
    init_pi.extend_from_slice(&[0u8; 32]);
    init_pi.extend_from_slice(&[0u8; 32]);
    init_pi.extend_from_slice(&3000u32.to_le_bytes());
    init_pi.extend_from_slice(&60i32.to_le_bytes());
    init_pi.extend_from_slice(&TEST_CHAIN_ID.to_le_bytes());
    w.deploy(pool_impl, &v3_pool_c, alice_tag, init_pi).await;

    let mut init_f = Vec::new();
    init_f.extend_from_slice(&alice_tag);
    init_f.extend_from_slice(vault_addr.as_bytes());
    init_f.extend_from_slice(pool_impl.as_bytes());
    init_f.extend_from_slice(&TEST_CHAIN_ID.to_le_bytes());
    w.deploy(factory_addr, &v3_factory_c, alice_tag, init_f).await;

    w.deploy(pm_addr, &v3_pm_c, alice_tag, TEST_CHAIN_ID.to_le_bytes().to_vec()).await;

    // 1. Create V3 Pool (fee = 3000 -> tickSpacing = 60) via FORTCLN1 cloneContract and initialize at tick 0 (2^96)
    let mut pl_cp = Vec::from(fip4_selector("createPool(tag32,tag32,u32)"));
    pl_cp.extend_from_slice(token_a.as_bytes());
    pl_cp.extend_from_slice(token_b.as_bytes());
    pl_cp.extend_from_slice(&3000u32.to_le_bytes());
    let pool_addr = Address(w.call_ok(factory_addr, alice_tag, pl_cp).await.try_into().unwrap());

    let mut pl_init = Vec::from(fip4_selector("initialize(uint256)"));
    pl_init.extend_from_slice(&u256_le(1u128 << 96));
    w.call_ok(pool_addr, alice_tag, pl_init).await;

    // 2. Fund pool via Vault for two overlapping shielded concentrated positions: [-600, 600] and [-120, 120]
    let mut pl_app = Vec::from(fip4_selector("approve(tag32,uint256)"));
    pl_app.extend_from_slice(vault_addr.as_bytes());
    pl_app.extend_from_slice(&u256_le(10_000_000));
    w.call_ok(token_a, alice_tag, pl_app).await;

    let mut pl_dep0 = Vec::from(fip4_selector("depositDirectToPool(tag32,tag32,uint128)"));
    pl_dep0.extend_from_slice(pool_addr.as_bytes());
    pl_dep0.extend_from_slice(token_a.as_bytes());
    pl_dep0.extend_from_slice(&2_000_000u128.to_le_bytes());
    w.call_ok(vault_addr, alice_tag, pl_dep0).await;

    let mut btree = ClientShieldedTree::new();
    let (b_idx, b_tw, b_m, b_s, b_bl) = frc34_mint(&mut w, token_b, &frc34_c, &mut btree, minter_sk, alice_pk, 10_000_000, b"v3-mb").await;
    frc34_deposit_to_escrow(&mut w, token_b, &frc34_c, &mut btree, alice_sk, b_idx, 10_000_000, b_tw, b_m, b_s, b_bl, vault_addr, 2_000_000, b"v3-eb").await;
    let mut pl_dep1 = Vec::from(fip4_selector("depositDirectToPool(tag32,tag32,uint128)"));
    pl_dep1.extend_from_slice(pool_addr.as_bytes());
    pl_dep1.extend_from_slice(token_b.as_bytes());
    pl_dep1.extend_from_slice(&2_000_000u128.to_le_bytes());
    w.call_ok(vault_addr, alice_tag, pl_dep1).await;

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

    let liq_before = read_u128_le(&w.call_ok(pool_addr, alice_tag, Vec::from(fip4_selector("liquidity()"))).await);
    assert_eq!(liq_before, 3_000_000);

    // 3. Large zeroForOne swap (25_000 TokenA -> TokenB) that crosses tick -120 and lands inside [-600, -120]!
    let mut pl_dep_sw = Vec::from(fip4_selector("depositDirectToPool(tag32,tag32,uint128)"));
    pl_dep_sw.extend_from_slice(pool_addr.as_bytes());
    pl_dep_sw.extend_from_slice(token_a.as_bytes());
    pl_dep_sw.extend_from_slice(&25_000u128.to_le_bytes());
    w.call_ok(vault_addr, alice_tag, pl_dep_sw).await;

    let (_, vds_k) = compute_domain_sep(vault_addr, TEST_CHAIN_ID);
    let sw_sec = d_hash(b"v3-sw-sec");
    let sw_non = d_hash(b"v3-sw-non");
    let sw_claim = p2_sponge(DOM_FS_CLAIM, &[vds_k, sw_sec, sw_non]);

    let mut pl_sw = Vec::from(fip4_selector("swapToShieldedClaim(bytes32,bool,int256,uint256)"));
    pl_sw.extend_from_slice(&d_bytes(&sw_claim));
    pl_sw.push(1u8); // zeroForOne = true
    pl_sw.extend_from_slice(&i256_le(25_000));
    pl_sw.extend_from_slice(&u256_le(4295128740)); // MIN_SQRT_RATIO + 1
    let sw_out = w.call_ok(pool_addr, [0x88; 32], pl_sw).await;
    let d0 = read_i256_i128(&sw_out[0..32]);
    let d1 = read_i256_i128(&sw_out[32..64]);
    assert_eq!(d0, 25_000);
    assert!(d1 < -20_000 && d1 > -25_000, "expected concentrated swap out ~24k, got {d1}");

    // Verify tick crossed below -120 and active liquidity dropped from 3_000_000 to 1_000_000!
    let slot0 = w.call_ok(pool_addr, alice_tag, Vec::from(fip4_selector("slot0()"))).await;
    let cur_tick = i32::from_le_bytes(slot0[32..36].try_into().unwrap());
    assert!(cur_tick < -120, "swap should have crossed tick -120, got {cur_tick}");
    let liq_after = read_u128_le(&w.call_ok(pool_addr, alice_tag, Vec::from(fip4_selector("liquidity()"))).await);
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

    let alice_tag = [0x11u8; 32];
    let minter_sk = d_hash(b"v4-minter");
    let minter_comm = p2_sponge(DOM_SPEND_PK, &[minter_sk]);
    let alice_sk = d_hash(b"v4-alice");
    let alice_pk = p2_sponge(DOM_SPEND_PK, &[alice_sk]);

    let token_a = Address([0x10u8; 32]); // FRC-20
    let token_b = Address([0x20u8; 32]); // FRC-34 Escrow
    let token_d = Address([0x30u8; 32]); // FRC-34 Escrow (pure FRC-34 / FRC-34 pool!)
    let vault_addr = Address([0x40u8; 32]);
    let math_addr = Address([0x70u8; 32]);
    let pm_addr = Address([0x71u8; 32]);
    let hook_addr = Address([0x72u8; 32]);
    let router_addr = Address([0x73u8; 32]);

    // Deploy tokens
    let mut init_a = Vec::new();
    push_fip4_bytes(&mut init_a, b"TokenA");
    push_fip4_bytes(&mut init_a, b"TKA");
    init_a.push(18);
    push_fip4_bytes(&mut init_a, b"https://fortitude.grexie.com/a.svg");
    init_a.extend_from_slice(&u256_le(100_000_000));
    init_a.extend_from_slice(&alice_tag);
    w.deploy(token_a, &frc20_c, alice_tag, init_a).await;

    let mut init_b = Vec::new();
    push_fip4_bytes(&mut init_b, b"ShieldedB");
    push_fip4_bytes(&mut init_b, b"sTKB");
    init_b.push(18);
    push_fip4_bytes(&mut init_b, b"https://fortitude.grexie.com/b.svg");
    init_b.extend_from_slice(&d_bytes(&minter_comm));
    init_b.extend_from_slice(&100_000_000u128.to_le_bytes());
    init_b.extend_from_slice(&TEST_CHAIN_ID.to_le_bytes());
    w.deploy(token_b, &frc34_c, alice_tag, init_b.clone()).await;
    w.deploy(token_d, &frc34_c, alice_tag, init_b).await;

    // Deploy Vault, MathEngine, V4 Singleton PoolManager, DynamicFeeHook, V4 Router
    let mut init_v = Vec::new();
    init_v.extend_from_slice(&[0u8; 32]);
    init_v.extend_from_slice(&TEST_CHAIN_ID.to_le_bytes());
    w.deploy(vault_addr, &vault_c, alice_tag, init_v).await;

    w.deploy(math_addr, &math_c, alice_tag, vec![]).await;

    let mut init_pm = Vec::new();
    init_pm.extend_from_slice(vault_addr.as_bytes());
    init_pm.extend_from_slice(math_addr.as_bytes());
    w.deploy(pm_addr, &pm_c, alice_tag, init_pm).await;

    let mut init_hook = Vec::new();
    init_hook.extend_from_slice(pm_addr.as_bytes());
    init_hook.extend_from_slice(&500u32.to_le_bytes());  // baseFee = 0.05%
    init_hook.extend_from_slice(&250u32.to_le_bytes());  // +0.025% per swap
    init_hook.extend_from_slice(&3000u32.to_le_bytes()); // maxFee = 0.30%
    w.deploy(hook_addr, &hook_c, alice_tag, init_hook).await;

    let mut init_r = Vec::new();
    init_r.extend_from_slice(pm_addr.as_bytes());
    init_r.extend_from_slice(vault_addr.as_bytes());
    init_r.extend_from_slice(&TEST_CHAIN_ID.to_le_bytes());
    w.deploy(router_addr, &router_c, alice_tag, init_r).await;

    // 1. Initialize Pool 0: TokenA (FRC-20) / TokenB (FRC-34) with DYNAMIC_FEE_FLAG (0x800000) + ShieldedDynamicFeeHook!
    let mut pl_i0 = Vec::from(fip4_selector("initialize(tag32,tag32,u32,i32,tag32,uint256)"));
    pl_i0.extend_from_slice(token_a.as_bytes());
    pl_i0.extend_from_slice(token_b.as_bytes());
    pl_i0.extend_from_slice(&0x800000u32.to_le_bytes());
    pl_i0.extend_from_slice(&60i32.to_le_bytes());
    pl_i0.extend_from_slice(hook_addr.as_bytes());
    pl_i0.extend_from_slice(&u256_le(1u128 << 96));
    let i0_out = w.call_ok(pm_addr, alice_tag, pl_i0).await;
    let pool_id0: [u8; 32] = i0_out[0..32].try_into().unwrap();

    // 2. Initialize Pool 1: TokenB (FRC-34) / TokenD (FRC-34) (pure shielded pair!) with fixed 3000 fee!
    let mut pl_i1 = Vec::from(fip4_selector("initialize(tag32,tag32,u32,i32,tag32,uint256)"));
    pl_i1.extend_from_slice(token_b.as_bytes());
    pl_i1.extend_from_slice(token_d.as_bytes());
    pl_i1.extend_from_slice(&3000u32.to_le_bytes());
    pl_i1.extend_from_slice(&60i32.to_le_bytes());
    pl_i1.extend_from_slice(&[0u8; 32]);
    pl_i1.extend_from_slice(&u256_le(1u128 << 96));
    let i1_out = w.call_ok(pm_addr, alice_tag, pl_i1).await;
    let pool_id1: [u8; 32] = i1_out[0..32].try_into().unwrap();

    // Verify ShieldedDynamicFeeHook recorded Pool 0 registration via afterInitialize!
    let mut pl_reg = Vec::from(fip4_selector("poolRegistered(bytes32)"));
    pl_reg.extend_from_slice(&pool_id0);
    assert_eq!(w.call_ok(hook_addr, alice_tag, pl_reg).await, vec![1u8]);

    // 3. Fund Router's Vault balance with TokenA (FRC-20), TokenB (FRC-34), and TokenD (FRC-34)
    let mut pl_app = Vec::from(fip4_selector("approve(tag32,uint256)"));
    pl_app.extend_from_slice(vault_addr.as_bytes());
    pl_app.extend_from_slice(&u256_le(5_000_000));
    w.call_ok(token_a, alice_tag, pl_app).await;

    let mut pl_da = Vec::from(fip4_selector("depositDirectToPool(tag32,tag32,uint128)"));
    pl_da.extend_from_slice(router_addr.as_bytes());
    pl_da.extend_from_slice(token_a.as_bytes());
    pl_da.extend_from_slice(&2_000_000u128.to_le_bytes());
    w.call_ok(vault_addr, alice_tag, pl_da).await;

    let mut btree = ClientShieldedTree::new();
    let (bi, btw, bm, bs, bbl) = frc34_mint(&mut w, token_b, &frc34_c, &mut btree, minter_sk, alice_pk, 5_000_000, b"v4-mb").await;
    frc34_deposit_to_escrow(&mut w, token_b, &frc34_c, &mut btree, alice_sk, bi, 5_000_000, btw, bm, bs, bbl, vault_addr, 3_000_000, b"v4-eb").await;
    let mut pl_db = Vec::from(fip4_selector("depositDirectToPool(tag32,tag32,uint128)"));
    pl_db.extend_from_slice(router_addr.as_bytes());
    pl_db.extend_from_slice(token_b.as_bytes());
    pl_db.extend_from_slice(&3_000_000u128.to_le_bytes());
    w.call_ok(vault_addr, alice_tag, pl_db).await;

    let mut dtree = ClientShieldedTree::new();
    let (di, dtw, dm, ds, dbl) = frc34_mint(&mut w, token_d, &frc34_c, &mut dtree, minter_sk, alice_pk, 5_000_000, b"v4-md").await;
    frc34_deposit_to_escrow(&mut w, token_d, &frc34_c, &mut dtree, alice_sk, di, 5_000_000, dtw, dm, ds, dbl, vault_addr, 2_000_000, b"v4-ed").await;
    let mut pl_dd = Vec::from(fip4_selector("depositDirectToPool(tag32,tag32,uint128)"));
    pl_dd.extend_from_slice(router_addr.as_bytes());
    pl_dd.extend_from_slice(token_d.as_bytes());
    pl_dd.extend_from_slice(&2_000_000u128.to_le_bytes());
    w.call_ok(vault_addr, alice_tag, pl_dd).await;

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
    assert_eq!(u32::from_le_bytes(w.call_ok(hook_addr, alice_tag, pl_fee.clone()).await[..4].try_into().unwrap()), 500);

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
    let out2 = read_u256_u128(&w.call_ok(router_addr, [0x88; 32], pl_s1).await);
    assert!(out2 > 4_900 && out2 < 5_000, "single-hop swap out2 got {out2}");
    assert_eq!(u32::from_le_bytes(w.call_ok(hook_addr, alice_tag, pl_fee).await[..4].try_into().unwrap()), 750);

    // Verify PoolManager flash-accounting deltas for ALL 3 currencies are EXACT 0!
    for cur in [token_a, token_b, token_d] {
        let mut pl_cd = Vec::from(fip4_selector("currencyDelta(tag32)"));
        pl_cd.extend_from_slice(cur.as_bytes());
        assert_eq!(read_i256_i128(&w.call_ok(pm_addr, alice_tag, pl_cd).await), 0);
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
    w.call_ok(router_addr, alice_tag, pl_don).await;
}
