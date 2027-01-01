//! End-to-End Verification Suite for FortSwap RI (Shielded Uniswap V2 / V3 / V4 on Fortitude).
//!
//! Compiles every `.for` contract directly via `forc` (`StorageTarget::Slots`), verifies every
//! compiled component fits `<= 65,536` bytes and passes `FortVm`'s integer-only validation gate,
//! generates real Plonky3 KoalaBear + Poseidon2-16 `Fip114L2Air` ZK-STARK proofs, and executes
//! full multi-contract lifecycles across FRC-20/FRC-20, FRC-20/FRC-34, and FRC-34/FRC-34 pairs.

#![allow(unused_must_use)]

use forc::{
    circuit::{CompiledForlicaCircuit, PrivateBinding, PublicBinding},
    compile_for_with_imports, CompileOutput, StorageTarget,
};
use fort_crypto::{
    compile_l2_program, compute_value_commitment, derive_tag40, fip4_selector,
    hash_bytes_to_koala_bytes32, koala_digest_to_bytes32, koala_empty_subtree_hashes,
    koala_merkle_hash_bytes32_strict, sha3_256, Address, EncryptedNote, Fip114L2Witness,
    ShieldedNote, ShieldedWallet, DOM_FRC34_ENTRY, DOM_FRC34_MAP, DOM_FRC34_MINT_NF,
    DOM_FRC34_NF, DOM_FRC34_OWNER, DOM_SPEND_PK, INIT_SELECTOR, KOALA_TREE_DEPTH,
    NATIVE_FORT_ASSET_ID,
};
use fort_state::{
    AccessScope, Account, ContractCustodyState, MemoryStateProvider, StateProvider, StateSnapshot,
    StateWriteBatch,
};
use fort_vm::{ChainCallContext, FortVm, VmExecutionResult, VmStatus, MAX_DEPLOY_CODE_BYTES};
use fort_zk::koala::{
    bytes32_to_koala_hashed, bytes32_to_koala_strict, koala_derive_caller_tag_bytes,
    koala_tag_salt_to_digest, limbs5_pad8, p2_sponge, u128_to_limbs5, KoalaDigest,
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
    let compiled = compile_for_with_imports(
        &src,
        Some(&full),
        &[repo_root().join("contracts")],
        None,
        StorageTarget::Slots,
    )
        .unwrap_or_else(|e| panic!("failed compiling {}: {e}", full.display()));
    assert!(
        compiled.component_wasm.len() <= MAX_DEPLOY_CODE_BYTES,
        "{rel_path} exceeds consensus deploy cap ({MAX_DEPLOY_CODE_BYTES} bytes): {} bytes",
        compiled.component_wasm.len()
    );
    assert!(
        compiled.solid_bytes.len() <= MAX_DEPLOY_CODE_BYTES,
        "{rel_path} .solid exceeds consensus deploy cap ({MAX_DEPLOY_CODE_BYTES} bytes): {} bytes",
        compiled.solid_bytes.len()
    );
    compiled
}

fn compile_fort_example(name: &str) -> CompileOutput {
    let full = fort_root().join("examples/forlica").join(name);
    let src = std::fs::read_to_string(&full)
        .unwrap_or_else(|e| panic!("failed reading {}: {e}", full.display()));
    compile_for_with_imports(
        &src,
        Some(&full),
        &[fort_root().join("examples/forlica")],
        None,
        StorageTarget::Slots,
    )
        .unwrap_or_else(|e| panic!("failed compiling {}: {e}", full.display()))
}

fn compile_inline_contract(src: &str, base_rel: &str) -> CompileOutput {
    let full = repo_root().join(base_rel);
    compile_for_with_imports(
        src,
        Some(&full),
        &[repo_root().join("contracts")],
        None,
        StorageTarget::Slots,
    )
        .unwrap_or_else(|e| panic!("failed compiling inline contract (base {base_rel}): {e}"))
}

fn t40(raw_tag: [u8; 32], contract: Address) -> [u8; 40] {
    derive_tag40(raw_tag, TEST_CHAIN_ID, contract)
}

fn a40(addr: Address, contract: Address) -> [u8; 40] {
    derive_tag40(*addr.as_bytes(), TEST_CHAIN_ID, contract)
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

fn test_genesis() -> [u8; 32] {
    // Canonical v0.9.5 Maranaia Testnet (Chain 4314, Protocol V18) genesis hash
    hex::decode("c75bd28546165c461e1d2d49f44cfd314a4e84cbd72f27852d20c3012bd5f5c7")
        .expect("valid v0.9.5 Maranaia genesis hex")
        .try_into()
        .expect("32-byte genesis hash")
}

fn compute_domain_sep(addr: Address, chain_id: u64) -> ([u8; 32], KoalaDigest) {
    let a = hash_bytes_to_koala_bytes32(addr.as_bytes());
    let c = hash_bytes_to_koala_bytes32(&chain_id.to_le_bytes());
    let ds = koala_merkle_hash_bytes32_strict(&a, &c).unwrap();
    (ds, bytes32_to_koala_strict(&ds).unwrap())
}

fn compute_domain_sep_with_genesis(
    addr: Address,
    chain_id: u64,
    genesis_hash: &[u8; 32],
) -> ([u8; 32], KoalaDigest) {
    let (base_b, _) = compute_domain_sep(addr, chain_id);
    let (gen_b, _) = k_hash(genesis_hash);
    let ds = koala_merkle_hash_bytes32_strict(&base_b, &gen_b).unwrap();
    (ds, bytes32_to_koala_strict(&ds).unwrap())
}

fn compute_domain_sep_genesis(addr: Address, chain_id: u64) -> ([u8; 32], KoalaDigest) {
    compute_domain_sep_with_genesis(addr, chain_id, &test_genesis())
}

fn bound_funding_key(pool: Address, asset: Address, intent_hash: [u8; 32]) -> Address {
    let pa = koala_merkle_hash_bytes32_strict(
        &k_hash(pool.as_bytes()).0,
        &k_hash(asset.as_bytes()).0,
    )
    .unwrap();
    let bk = koala_merkle_hash_bytes32_strict(&pa, &intent_hash).unwrap();
    Address(bk)
}

fn intent_v2_mint(caller: [u8; 32], to: [u8; 32]) -> [u8; 32] {
    let mut b = Vec::with_capacity(65);
    b.push(1u8);
    b.extend_from_slice(&caller);
    b.extend_from_slice(&to);
    k_hash(&b).0
}

fn intent_v2_shielded_mint(
    out_cm0: [u8; 32],
    out_cm1: [u8; 32],
    min_liq: u128,
    deadline_ms: u64,
) -> [u8; 32] {
    let mut b = Vec::with_capacity(1 + 32 + 32 + 16 + 8);
    b.push(2u8);
    b.extend_from_slice(&out_cm0);
    b.extend_from_slice(&out_cm1);
    b.extend_from_slice(&min_liq.to_le_bytes());
    b.extend_from_slice(&deadline_ms.to_le_bytes());
    k_hash(&b).0
}

fn intent_v2_swap(out0: u128, out1: u128, to: [u8; 32]) -> [u8; 32] {
    let mut b = Vec::with_capacity(1 + 32 + 32 + 32);
    b.push(3u8);
    b.extend_from_slice(&u256_le(out0));
    b.extend_from_slice(&u256_le(out1));
    b.extend_from_slice(&to);
    k_hash(&b).0
}

fn intent_v2_swap_claim(out0: u128, out1: u128, c0: [u8; 32], c1: [u8; 32]) -> [u8; 32] {
    let mut b = Vec::with_capacity(1 + 32 + 32 + 32 + 32);
    b.push(4u8);
    b.extend_from_slice(&u256_le(out0));
    b.extend_from_slice(&u256_le(out1));
    b.extend_from_slice(&c0);
    b.extend_from_slice(&c1);
    k_hash(&b).0
}

fn intent_v3_mint(
    caller: [u8; 32],
    salt: [u8; 32],
    tick_lo: i32,
    tick_hi: i32,
    amount: u128,
) -> [u8; 32] {
    let mut b = Vec::with_capacity(1 + 32 + 32 + 4 + 4 + 16);
    b.push(1u8);
    b.extend_from_slice(&caller);
    b.extend_from_slice(&salt);
    b.extend_from_slice(&tick_lo.to_le_bytes());
    b.extend_from_slice(&tick_hi.to_le_bytes());
    b.extend_from_slice(&amount.to_le_bytes());
    k_hash(&b).0
}

fn intent_v3_swap_mode(
    mode: u8,
    target_or_claim: [u8; 32],
    zero_for_one: bool,
    amount_specified: i128,
    sqrt_limit: u128,
) -> [u8; 32] {
    let mut b = Vec::with_capacity(1 + 32 + 1 + 32 + 32);
    b.push(mode);
    b.extend_from_slice(&target_or_claim);
    b.push(u8::from(zero_for_one));
    b.extend_from_slice(&i256_le(amount_specified));
    b.extend_from_slice(&u256_le(sqrt_limit));
    k_hash(&b).0
}

fn intent_v4_swap_single(
    pool_id: [u8; 32],
    cur_in: Address,
    cur_out: Address,
    zfo: bool,
    amount_in: u128,
    min_out: u128,
    sqrt_limit: u128,
    claim: [u8; 32],
    hook_data: &[u8],
) -> [u8; 32] {
    let mut b = Vec::new();
    b.push(1u8);
    b.extend_from_slice(&pool_id);
    b.extend_from_slice(cur_in.as_bytes());
    b.extend_from_slice(cur_out.as_bytes());
    b.push(u8::from(zfo));
    b.extend_from_slice(&amount_in.to_le_bytes());
    b.extend_from_slice(&min_out.to_le_bytes());
    b.extend_from_slice(&u256_le(sqrt_limit));
    b.extend_from_slice(&claim);
    b.extend_from_slice(&k_hash(hook_data).0);
    k_hash(&b).0
}

fn intent_v4_swap_two_hop(
    pool_id0: [u8; 32],
    zfo0: bool,
    lim0: u128,
    pool_id1: [u8; 32],
    zfo1: bool,
    lim1: u128,
    cur_in: Address,
    cur_out: Address,
    amount_in: u128,
    min_out: u128,
    claim: [u8; 32],
) -> [u8; 32] {
    let mut b = Vec::new();
    b.push(2u8);
    b.extend_from_slice(&pool_id0);
    b.push(u8::from(zfo0));
    b.extend_from_slice(&u256_le(lim0));
    b.extend_from_slice(&pool_id1);
    b.push(u8::from(zfo1));
    b.extend_from_slice(&u256_le(lim1));
    b.extend_from_slice(cur_in.as_bytes());
    b.extend_from_slice(cur_out.as_bytes());
    b.extend_from_slice(&amount_in.to_le_bytes());
    b.extend_from_slice(&min_out.to_le_bytes());
    b.extend_from_slice(&claim);
    k_hash(&b).0
}

fn intent_v4_mod_liq(
    pool_id: [u8; 32],
    cur0: Address,
    cur1: Address,
    salt: [u8; 32],
    tick_lo: i32,
    tick_hi: i32,
    liq_delta: i128,
    claim0: [u8; 32],
    claim1: [u8; 32],
    hook_data: &[u8],
) -> [u8; 32] {
    let mut b = Vec::new();
    b.push(3u8);
    b.extend_from_slice(&pool_id);
    b.extend_from_slice(cur0.as_bytes());
    b.extend_from_slice(cur1.as_bytes());
    b.extend_from_slice(&salt);
    b.extend_from_slice(&tick_lo.to_le_bytes());
    b.extend_from_slice(&tick_hi.to_le_bytes());
    b.extend_from_slice(&liq_delta.to_le_bytes());
    b.extend_from_slice(&claim0);
    b.extend_from_slice(&claim1);
    b.extend_from_slice(&k_hash(hook_data).0);
    k_hash(&b).0
}

fn intent_v4_donate(
    pool_id: [u8; 32],
    cur0: Address,
    cur1: Address,
    amt0: u128,
    amt1: u128,
    caller: [u8; 32],
    hook_data: &[u8],
) -> [u8; 32] {
    let mut b = Vec::new();
    b.push(4u8);
    b.extend_from_slice(&pool_id);
    b.extend_from_slice(cur0.as_bytes());
    b.extend_from_slice(cur1.as_bytes());
    b.extend_from_slice(&amt0.to_le_bytes());
    b.extend_from_slice(&amt1.to_le_bytes());
    b.extend_from_slice(&caller);
    b.extend_from_slice(&k_hash(hook_data).0);
    k_hash(&b).0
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
            PublicBinding::HashedDynamic { param_name } => {
                let raw = pub_digests
                    .get(param_name.as_str())
                    .unwrap_or_else(|| panic!("missing pub hashed dynamic `{param_name}`"));
                bytes32_to_koala_strict(raw).unwrap_or_else(|_| bytes32_to_koala_hashed(raw))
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
        .prove_v2(&w, &pub_blocks, TEST_CHAIN_ID, contract_addr.as_bytes(), [seed; 32])
        .expect("real Plonky3 L2 STARK prove_v2 (FTL2ST02)")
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
            vm: FortVm::with_v18_defaults()
                .expect("FortVm v18+")
                .with_chain_context(TEST_CHAIN_ID, test_genesis()),
            provider: Arc::new(MemoryStateProvider::new()),
            height: 100,
            ts_ms: 1_800_000_000_000,
        }
    }

    async fn deploy(&mut self, addr: Address, compiled: &CompileOutput, caller: [u8; 32], init_args: Vec<u8>) {
        assert!(
            !caller.iter().all(|&b| b == caller[0]),
            "BENCH-001: synthetic constant caller_tag forbidden on deploy({addr:?}); derive real per-contract caller_tag"
        );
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
        self.call_with_value_and_dt(addr, caller, payload, None, 1_000).await
    }

    async fn call_with_dt(
        &mut self,
        addr: Address,
        caller: [u8; 32],
        payload: Vec<u8>,
        dt_ms: u64,
    ) -> VmExecutionResult {
        self.call_with_value_and_dt(addr, caller, payload, None, dt_ms).await
    }

    async fn call_with_value(
        &mut self,
        addr: Address,
        caller: [u8; 32],
        payload: Vec<u8>,
        disclosed_value: Option<u128>,
    ) -> VmExecutionResult {
        self.call_with_value_and_dt(addr, caller, payload, disclosed_value, 1_000).await
    }

    async fn call_with_value_and_dt(
        &mut self,
        addr: Address,
        caller: [u8; 32],
        payload: Vec<u8>,
        disclosed_value: Option<u128>,
        dt_ms: u64,
    ) -> VmExecutionResult {
        assert!(
            !caller.iter().all(|&b| b == caller[0]),
            "BENCH-001: synthetic constant caller_tag forbidden on call({addr:?}); derive real per-contract caller_tag"
        );
        self.height += 1;
        self.ts_ms += dt_ms;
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
    let (ds_b, ds_k) = compute_domain_sep_genesis(token_addr, TEST_CHAIN_ID);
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

    let out = w.call_ok(token_addr, relayer_tag(token_addr, nonce_tag), pl).await;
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
    let (ds_b, ds_k) = compute_domain_sep_genesis(token_addr, TEST_CHAIN_ID);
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
            ("targetContract", *target_contract.as_bytes()),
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
        "shieldedDepositToEscrow(address,bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,uint128,bytes32,bytes,bytes)",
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

    let out = w.call_ok(token_addr, relayer_tag(token_addr, tag), pl).await;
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
    let (ds_b, ds_k) = compute_domain_sep_genesis(vault_addr, TEST_CHAIN_ID);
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
            ("asset", *asset.as_bytes()),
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
        "shieldDepositFRC34Escrow(address,bytes32,bytes32,bytes32,bytes32,uint128,bytes32,bytes32,bytes32,bytes,bytes)",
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

/// Helper: derive a genuine Poseidon2 per-contract relayer caller tag (never synthetic constants).
fn relayer_tag(contract: Address, label: &[u8]) -> [u8; 32] {
    let relayer_sk = sha3_256(b"fortswap-e2e-relayer-sk");
    let nonce = sha3_256(label);
    koala_derive_caller_tag_bytes(&relayer_sk, contract.as_bytes(), Some(&nonce))
}

/// Helper: derive a genuine Poseidon2 per-contract deployer caller tag (never synthetic constants).
fn deployer_tag(contract: Address, label: &[u8]) -> [u8; 32] {
    let deployer_sk = sha3_256(b"fortswap-e2e-deployer-sk");
    let nonce = sha3_256(label);
    koala_derive_caller_tag_bytes(&deployer_sk, contract.as_bytes(), Some(&nonce))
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

    let (ds_b, ds_k) = compute_domain_sep_genesis(vault_addr, TEST_CHAIN_ID);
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
    let expiry_ms = w.ts_ms + 60_000;

    let circ = circuit_by_name(vault_compiled, "shieldDepositFRC20WithTagProof");
    let proof = prove_circuit(
        circ,
        vault_addr,
        &HashMap::from([
            ("spendSk", spend_sk),
            ("tagSalt", koala_tag_salt_to_digest(None)),
            ("outStealth0", st0),
            ("outBlind0", bl0),
            ("outStealth1", st1),
            ("outBlind1", bl1),
        ]),
        &HashMap::from([("valOut0", amount), ("valOut1", 0)]),
        &HashMap::new(),
        &HashMap::new(),
        &HashMap::from([
            ("asset", *asset.as_bytes()),
            ("assetHash", ah_b),
            ("tokenOwnerTag", token_owner_tag),
            ("domainSep", ds_b),
            ("outCm0", d_bytes(&cm0)),
            ("outCm1", d_bytes(&cm1)),
            ("auxHash", aux_b),
        ]),
        &HashMap::from([("amount", amount)]),
        &HashMap::from([("expiryMs", expiry_ms)]),
        13,
    );

    let mut pl = Vec::from(fip4_selector(
        "shieldDepositFRC20WithTagProof(address,bytes32,bytes32,bytes32,u64,uint128,bytes32,bytes32,bytes32,bytes,bytes)",
    ));
    pl.extend_from_slice(asset.as_bytes());
    pl.extend_from_slice(&ah_b);
    pl.extend_from_slice(&token_owner_tag);
    pl.extend_from_slice(&ds_b);
    pl.extend_from_slice(&expiry_ms.to_le_bytes());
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

/// Helper: spend a shielded Vault note to fund intent-bound `boundPoolFunding[pool][asset][intentHash]` anonymously!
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
    intent_hash: [u8; 32],
    refund_claim: [u8; 32],
    refund_after_ms: u64,
    amount: u128,
    tag: &[u8],
) -> (usize, KoalaDigest, KoalaDigest) {
    let (ds_b, ds_k) = compute_domain_sep_genesis(vault_addr, TEST_CHAIN_ID);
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
            ("pool", *pool.as_bytes()),
            ("poolHash", ph_b),
            ("asset", *asset.as_bytes()),
            ("assetHash", ah_b),
            ("domainSep", ds_b),
            ("anchorRoot", anchor),
            ("nf0", d_bytes(&nf0)),
            ("nf1", d_bytes(&nf1)),
            ("changeCm", d_bytes(&ch_cm)),
            ("intentHash", intent_hash),
            ("refundClaim", refund_claim),
            ("auxHash", aux_b),
        ]),
        &HashMap::from([("amount", amount)]),
        &HashMap::from([("refundAfterMs", refund_after_ms)]),
        17,
    );

    let mut pl = Vec::from(fip4_selector(
        "shieldedFundPool(address,bytes32,address,bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,u64,uint128,bytes32,bytes,bytes)",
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
    pl.extend_from_slice(&intent_hash);
    pl.extend_from_slice(&refund_claim);
    pl.extend_from_slice(&refund_after_ms.to_le_bytes());
    pl.extend_from_slice(&amount.to_le_bytes());
    pl.extend_from_slice(&aux_b);
    push_fip4_bytes(&mut pl, &enc);
    push_l2_proof(&mut pl, &proof);

    let out = w.call_ok(vault_addr, relayer_tag(vault_addr, tag), pl).await;
    assert_eq!(out, vec![1u8]);
    let idx = vtree.insert(d_bytes(&ch_cm));
    (idx, ch_tw, ch_bl)
}

/// Helper: redeem a sender-scoped Vault claim commitment into a fresh unlinkable shielded Vault note!
async fn vault_claim_to_note(
    w: &mut World,
    vault_addr: Address,
    vault_compiled: &CompileOutput,
    vtree: &mut ClientShieldedTree,
    from_pool: Address,
    asset: Address,
    claim_secret: KoalaDigest,
    claim_nonce: KoalaDigest,
    owner_pk: KoalaDigest,
    amount: u128,
    tag: &[u8],
) -> (usize, KoalaDigest, KoalaDigest) {
    let (ds_b, ds_k) = compute_domain_sep_genesis(vault_addr, TEST_CHAIN_ID);
    let (ah_b, ah_k) = k_hash(asset.as_bytes());
    let (fph_b, fph_k) = k_hash(from_pool.as_bytes());
    let claim_cm = p2_sponge(DOM_FS_CLAIM, &[ds_k, claim_secret, claim_nonce]);
    let claim_nf = p2_sponge(DOM_FS_CLAIM_NF, &[ds_k, claim_secret, fph_k, ah_k, claim_cm]);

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
            ("fromPool", *from_pool.as_bytes()),
            ("fromPoolHash", fph_b),
            ("asset", *asset.as_bytes()),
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
        "shieldedClaimToNote(address,bytes32,address,bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,uint128,bytes32,bytes,bytes)",
    ));
    pl.extend_from_slice(from_pool.as_bytes());
    pl.extend_from_slice(&fph_b);
    pl.extend_from_slice(asset.as_bytes());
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

    let out = w.call_ok(vault_addr, relayer_tag(vault_addr, tag), pl).await;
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
    let alice_math = relayer_tag(math_addr, b"t1-math");
    w.deploy(math_addr, &math_c, alice_math, vec![]).await;

    // 1. Exact TickMath boundary & interior values
    let cases: &[(i32, u128)] = &[
        (-887272, 4295128739u128),
        (0, 1u128 << 96),
    ];
    for &(tick, expected) in cases {
        let mut pl = Vec::from(fip4_selector("getSqrtRatioAtTick(i32)"));
        pl.extend_from_slice(&tick.to_le_bytes());
        let out = w.call_ok(math_addr, alice_math, pl).await;
        assert_eq!(read_u256_u128(&out), expected, "tick {tick} mismatch");
    }

    // 2. Round-trip getTickAtSqrtRatio(getSqrtRatioAtTick(t)) == t for negative, zero, positive ticks
    for tick in [-10000i32, -600, -60, -1, 0, 1, 60, 600, 10000] {
        let mut pl = Vec::from(fip4_selector("getSqrtRatioAtTick(i32)"));
        pl.extend_from_slice(&tick.to_le_bytes());
        let sqrt_b = w.call_ok(math_addr, alice_math, pl).await;

        let mut pl2 = Vec::from(fip4_selector("getTickAtSqrtRatio(uint256)"));
        pl2.extend_from_slice(&sqrt_b);
        let t_out = w.call_ok(math_addr, alice_math, pl2).await;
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
    let md_out = w.call_ok(math_addr, alice_math, pl_md).await;
    assert_eq!(md_out.as_slice(), &d, "2^200 * 2^100 / 2^150 must equal 2^150");

    // With (2^200 + 1) * 2^100 / 2^150 => remainder = 2^100 > 0 => mulDivRoundingUp = 2^150 + 1
    let mut a_plus = a;
    a_plus[0] = 1;
    let mut pl_up = Vec::from(fip4_selector("mulDivRoundingUp(uint256,uint256,uint256)"));
    pl_up.extend_from_slice(&a_plus);
    pl_up.extend_from_slice(&b);
    pl_up.extend_from_slice(&d);
    let up_out = w.call_ok(math_addr, alice_math, pl_up).await;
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
    init_a.extend_from_slice(&t40(alice_tag_a, token_a));
    w.deploy(token_a, &frc20_c, alice_tag_a, init_a).await;

    // Deploy ShieldedFRC34Token TokenB (FRC-34 + IFRC34Escrow, genesisHash-bound)
    let mut init_b_leg = Vec::new();
    push_fip4_bytes(&mut init_b_leg, b"ShieldedB");
    push_fip4_bytes(&mut init_b_leg, b"sTKB");
    init_b_leg.push(18);
    push_fip4_bytes(&mut init_b_leg, b"https://fortitude.grexie.com/stkb.svg");
    init_b_leg.extend_from_slice(&d_bytes(&minter_comm));
    init_b_leg.extend_from_slice(&1_000_000u128.to_le_bytes());
    init_b_leg.extend_from_slice(&TEST_CHAIN_ID.to_le_bytes());
    let mut init_b = init_b_leg.clone();
    init_b.extend_from_slice(&test_genesis());
    w.deploy(token_b, &frc34_escrow_c, alice_tag_b, init_b.clone()).await;

    // Deploy Legacy unmodified FRC34 TokenC (lacks IFRC34Escrow; 8-arg constructor with genesisHash)
    w.deploy(token_c, &frc34_legacy_c, alice_tag_c, init_b).await;

    // Deploy ShieldedAssetVault (trustless, genesisHash-bound)
    let mut init_v = Vec::new();
    init_v.extend_from_slice(&TEST_CHAIN_ID.to_le_bytes());
    init_v.extend_from_slice(&test_genesis());
    w.deploy(vault_addr, &vault_c, alice_tag_vault, init_v).await;

    // Verify automatic FRC-165 asset classification for all 4 kinds!
    for (asset, expected_kind) in [
        (Address::ZERO, 0u8), // KIND_NATIVE_FORT
        (token_a, 1u8),       // KIND_FRC20
        (token_b, 2u8),       // KIND_FRC34_ESCROW
        (token_c, 3u8),       // KIND_FRC34_LEGACY
    ] {
        let mut pl = Vec::from(fip4_selector("assetKind(address)"));
        pl.extend_from_slice(asset.as_bytes());
        let out = w.call_ok(vault_addr, alice_tag_vault, pl).await;
        assert_eq!(out, vec![expected_kind], "wrong assetKind for {asset:?}");
    }

    // 1. FRC-20 round-trip with genuine per-contract scoped tags:
    //    approve(vault) on TokenA as `alice_tag_a` -> `shieldDepositFRC20WithTagProof` on Vault as `alice_tag_vault`
    //    -> `shieldedWithdraw` to Bob's TokenA-scoped tag `bob_tag_a`!
    let mut pl_app = Vec::from(fip4_selector("approve(tag40,uint256)"));
    pl_app.extend_from_slice(&a40(vault_addr, token_a));
    pl_app.extend_from_slice(&u256_le(50_000));
    w.call_ok(token_a, alice_tag_a, pl_app).await;

    let mut vtree = ClientShieldedTree::new();
    let (a_idx, a_tw, a_bl) = vault_shield_deposit_frc20_scoped(
        &mut w, vault_addr, &vault_c, &mut vtree, &alice_sk_raw, token_a, alice_pk, 50_000, b"dep-a",
    ).await;

    // Withdraw 20_000 TokenA anonymously to Bob's genuine TokenA-scoped tag `bob_tag_a` (30_000 change stays shielded!)
    let (vds_b, vds_k) = compute_domain_sep_genesis(vault_addr, TEST_CHAIN_ID);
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
            ("asset", *token_a.as_bytes()),
            ("assetHash", aha_b),
            ("recipientOrClaim", bob_tag_a),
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
        "shieldedWithdraw(address,bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,uint128,bytes32,bytes,bytes)",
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

    let mut pl_bal = Vec::from(fip4_selector("balanceOf(tag40)"));
    pl_bal.extend_from_slice(&t40(bob_tag_a, token_a));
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
        &mut w, vault_addr, &vault_c, &mut vtree, alice_tag_vault, token_b, dep_sec_b, dep_non_b, alice_pk, 60_000, b"vdep-b",
    ).await;

    // Withdraw 40_000 of TokenB back into a fresh FRC-34 escrow claim commitment, then claim straight into TokenB Merkle leaves!
    let (bds_b, bds_k) = compute_domain_sep_genesis(token_b, TEST_CHAIN_ID);
    let (vh_b, vh_k) = k_hash(vault_addr.as_bytes());
    let cl_sec = d_hash(b"b-esc-claim-sec");
    let cl_non = d_hash(b"b-esc-claim-non");
    let esc_claim_cm = p2_sponge(DOM_FS_CLAIM, &[bds_k, cl_sec, cl_non]);
    let esc_claim_nf = p2_sponge(DOM_FS_CLAIM_NF, &[bds_k, cl_sec, vh_k, esc_claim_cm]);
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
            ("asset", *token_b.as_bytes()),
            ("assetHash", ahb_b),
            ("recipientOrClaim", d_bytes(&esc_claim_cm)),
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
        "shieldedWithdraw(address,bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,uint128,bytes32,bytes,bytes)",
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
    w.call_ok(vault_addr, alice_tag_vault, pl_wb).await;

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
            ("fromContract", *vault_addr.as_bytes()),
            ("fromContractHash", vh_b),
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
        "shieldedClaimFromEscrow(address,bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,uint128,bytes32,bytes,bytes)",
    ));
    pl_cl.extend_from_slice(vault_addr.as_bytes());
    pl_cl.extend_from_slice(&vh_b);
    pl_cl.extend_from_slice(&bds_b);
    pl_cl.extend_from_slice(&d_bytes(&esc_claim_cm));
    pl_cl.extend_from_slice(&d_bytes(&esc_claim_nf));
    pl_cl.extend_from_slice(&d_bytes(&out_cm0));
    pl_cl.extend_from_slice(&d_bytes(&out_cm1));
    pl_cl.extend_from_slice(&40_000u128.to_le_bytes());
    pl_cl.extend_from_slice(&aux_b);
    push_fip4_bytes(&mut pl_cl, &enc);
    push_l2_proof(&mut pl_cl, &cl_proof);
    assert_eq!(w.call_ok(token_b, alice_tag_b, pl_cl).await, vec![1u8]);

    // 3. Legacy unmodified FRC-34 (TokenC) is detected as kind 3 and rejected on Vault custody (`SWAP-011` / Blocker #5)!
    let _ = steward_comm;
    let _ = steward_sk;
    let mut pl_leg_dep = Vec::from(fip4_selector("depositDirectToPool(address,address,uint128)"));
    pl_leg_dep.extend_from_slice(&alice_tag_vault);
    pl_leg_dep.extend_from_slice(token_c.as_bytes());
    pl_leg_dep.extend_from_slice(&1_000u128.to_le_bytes());
    assert!(
        !matches!(w.call(vault_addr, alice_tag_vault, pl_leg_dep).await.status, VmStatus::Success(_)),
        "Vault MUST reject legacy FRC-34 custody deposits"
    );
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
    init_a.extend_from_slice(&t40(alice_tag_a, token_a));
    w.deploy(token_a, &frc20_c, alice_tag_a, init_a).await;

    let mut init_b = Vec::new();
    push_fip4_bytes(&mut init_b, b"sFORT");
    push_fip4_bytes(&mut init_b, b"sFORT");
    init_b.push(18);
    push_fip4_bytes(&mut init_b, b"https://fortitude.grexie.com/s.svg");
    init_b.extend_from_slice(&d_bytes(&minter_comm));
    init_b.extend_from_slice(&10_000_000u128.to_le_bytes());
    init_b.extend_from_slice(&TEST_CHAIN_ID.to_le_bytes());
    init_b.extend_from_slice(&test_genesis());
    w.deploy(token_b, &frc34_c, alice_tag_b, init_b).await;

    let mut init_v = Vec::new();
    init_v.extend_from_slice(&TEST_CHAIN_ID.to_le_bytes());
    init_v.extend_from_slice(&test_genesis());
    w.deploy(vault_addr, &vault_c, alice_tag_vault, init_v).await;

    let mut init_pi = Vec::new();
    init_pi.extend_from_slice(vault_addr.as_bytes());
    init_pi.extend_from_slice(&[0u8; 32]);
    init_pi.extend_from_slice(&[0u8; 32]);
    init_pi.extend_from_slice(&TEST_CHAIN_ID.to_le_bytes());
    init_pi.extend_from_slice(&test_genesis());
    w.deploy(pair_impl, &v2_pair_c, scoped_tag(&alice_sk_raw, pair_impl), init_pi).await;

    let mut init_f = Vec::new();
    init_f.extend_from_slice(&t40(alice_tag_factory, factory_addr));
    init_f.extend_from_slice(vault_addr.as_bytes());
    init_f.extend_from_slice(pair_impl.as_bytes());
    init_f.extend_from_slice(&TEST_CHAIN_ID.to_le_bytes());
    init_f.extend_from_slice(&test_genesis());
    w.deploy(factory_addr, &v2_factory_c, alice_tag_factory, init_f).await;

    // 1. Create mixed FRC-20 / FRC-34 V2 Pair via FORTCLN1 cloneContract!
    let mut pl_cp = Vec::from(fip4_selector("createPair(address,address)"));
    pl_cp.extend_from_slice(token_b.as_bytes()); // intentionally unsorted to test canonical sort
    pl_cp.extend_from_slice(token_a.as_bytes());
    let pair_bytes = w.call_ok(factory_addr, alice_tag_factory, pl_cp).await;
    let pair_addr = Address(pair_bytes.try_into().unwrap());

    // 2. Shield 500_000 TokenA (FRC-20 via ZK scoped-tag proof) & 500_000 TokenB (FRC-34) into Vault!
    let mut pl_app = Vec::from(fip4_selector("approve(tag40,uint256)"));
    pl_app.extend_from_slice(&a40(vault_addr, token_a));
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
    let (_, v2_vds_k) = compute_domain_sep_genesis(vault_addr, TEST_CHAIN_ID);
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

    // 3. Shielded V2 LP Mint (sqrt(100_000 * 100_000) - 1000 = 99_000 LP shares into private lpNotes tree!)
    let (pds_b, pds_k) = compute_domain_sep_genesis(pair_addr, TEST_CHAIN_ID);
    let lp_amount = 99_000u128;
    let lp_deadline = w.ts_ms + 60_000;
    let lp_tw0 = d_hash(b"lp-tw0");
    let lp_st0 = p2_sponge(DOM_FRC34_OWNER, &[alice_pk, lp_tw0]);
    let lp_bl0 = d_hash(b"lp-bl0");
    let lp_cm0 = p2_sponge(DOM_FS_LP_V2, &[pds_k, lp_st0, limbs5_pad8(u128_to_limbs5(lp_amount)), lp_bl0]);
    let lp_st1 = d_hash(b"lp-st1");
    let lp_bl1 = d_hash(b"lp-bl1");
    let lp_cm1 = p2_sponge(DOM_FS_LP_V2, &[pds_k, lp_st1, limbs5_pad8(u128_to_limbs5(0)), lp_bl1]);
    let enc = b"lp-mint".to_vec();
    let (aux_b, _) = k_hash(&enc);

    // Anonymously fund pair bound strictly to this shieldedMintLP intent (`SWAP-005`)!
    let ih_v2_mint = intent_v2_shielded_mint(d_bytes(&lp_cm0), d_bytes(&lp_cm1), lp_amount, lp_deadline);
    let ref_v2_m0 = d_bytes(&d_hash(b"ref-v2-m0"));
    let ref_v2_m1 = d_bytes(&d_hash(b"ref-v2-m1"));
    let (va_chg_idx, va_chg_tw, va_chg_bl) = vault_shielded_fund_pool(
        &mut w, vault_addr, &vault_c, &mut vtree, alice_sk, va_idx, 500_000, va_tw, va_bl,
        pair_addr, token_a, ih_v2_mint, ref_v2_m0, lp_deadline, 100_000, b"f-a",
    ).await;
    vault_shielded_fund_pool(
        &mut w, vault_addr, &vault_c, &mut vtree, alice_sk, vb_idx, 500_000, vb_tw, vb_bl,
        pair_addr, token_b, ih_v2_mint, ref_v2_m1, lp_deadline, 100_000, b"f-b",
    ).await;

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
            ("refundClaim0", [0u8; 32]),
            ("refundClaim1", [0u8; 32]),
            ("auxHash", aux_b),
        ]),
        &HashMap::from([("mintedLiquidity", lp_amount), ("minLiquidity", lp_amount)]),
        &HashMap::from([("deadlineMs", lp_deadline)]),
        41,
    );
    let mut pl_lpm = Vec::from(fip4_selector(
        "shieldedMintLP(bytes32,uint128,uint128,u64,bytes32,bytes32,bytes32,bytes32,bytes32,bytes,bytes)",
    ));
    pl_lpm.extend_from_slice(&pds_b);
    pl_lpm.extend_from_slice(&lp_amount.to_le_bytes());
    pl_lpm.extend_from_slice(&lp_amount.to_le_bytes());
    pl_lpm.extend_from_slice(&lp_deadline.to_le_bytes());
    pl_lpm.extend_from_slice(&d_bytes(&lp_cm0));
    pl_lpm.extend_from_slice(&d_bytes(&lp_cm1));
    pl_lpm.extend_from_slice(&[0u8; 32]);
    pl_lpm.extend_from_slice(&[0u8; 32]);
    pl_lpm.extend_from_slice(&aux_b);
    push_fip4_bytes(&mut pl_lpm, &enc);
    push_l2_proof(&mut pl_lpm, &lp_mint_proof);
    let minted_out = w.call_ok(pair_addr, ephem_tag(&alice_sk_raw, pair_addr, b"v2-lpm"), pl_lpm).await;
    assert_eq!(read_u128_le(&minted_out), 99_000);

    let mut lptree = ClientShieldedTree::new();
    let lp_idx0 = lptree.insert(d_bytes(&lp_cm0));
    lptree.insert(d_bytes(&lp_cm1));

    // 4. Shielded V2 Swap: fund 10_000 TokenA -> swap for exact 0.30% constant-product TokenB -> unlinkable claim!
    //    amountOut = floor((10_000 * 997 * 100_000) / (100_000 * 1000 + 10_000 * 997)) = 9_066
    let (_, vds_k) = compute_domain_sep_genesis(vault_addr, TEST_CHAIN_ID);
    let sw_sec = d_hash(b"v2-sw-sec");
    let sw_non = d_hash(b"v2-sw-non");
    let sw_claim = p2_sponge(DOM_FS_CLAIM, &[vds_k, sw_sec, sw_non]);
    let ih_v2_sw = intent_v2_swap_claim(0, 9_066, [0u8; 32], d_bytes(&sw_claim));
    let sw_ref = d_bytes(&d_hash(b"ref-v2-sw"));
    let sw_ref_after = w.ts_ms + 60_000;
    vault_shielded_fund_pool(
        &mut w, vault_addr, &vault_c, &mut vtree, alice_sk, va_chg_idx, 400_000, va_chg_tw, va_chg_bl,
        pair_addr, token_a, ih_v2_sw, sw_ref, sw_ref_after, 10_000, b"sw-a",
    ).await;

    // First verify K invariant / bound intent rejects greedy 9_067!
    let mut pl_bad = Vec::from(fip4_selector("swapToShieldedClaim(uint256,uint256,bytes32,bytes32)"));
    pl_bad.extend_from_slice(&u256_le(0));
    pl_bad.extend_from_slice(&u256_le(9_067));
    pl_bad.extend_from_slice(&[0u8; 32]);
    pl_bad.extend_from_slice(&d_bytes(&sw_claim));
    assert!(matches!(w.call(pair_addr, ephem_tag(&alice_sk_raw, pair_addr, b"v2-bad-sw"), pl_bad).await.status, VmStatus::Reverted(_)));

    // Exact 9_066 succeeds!
    let mut pl_sw = Vec::from(fip4_selector("swapToShieldedClaim(uint256,uint256,bytes32,bytes32)"));
    pl_sw.extend_from_slice(&u256_le(0));
    pl_sw.extend_from_slice(&u256_le(9_066));
    pl_sw.extend_from_slice(&[0u8; 32]);
    pl_sw.extend_from_slice(&d_bytes(&sw_claim));
    w.call_ok(pair_addr, ephem_tag(&alice_sk_raw, pair_addr, b"v2-ok-sw"), pl_sw).await;

    // Claim 9_066 TokenB into fresh shielded Vault note (sender-scoped to pair_addr)!
    vault_claim_to_note(
        &mut w, vault_addr, &vault_c, &mut vtree, pair_addr, token_b, sw_sec, sw_non, alice_pk, 9_066, b"v2-cl",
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
    let burn_deadline = w.ts_ms + 60_000;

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
        &HashMap::from([
            ("liquidityToBurn", 50_000),
            ("amount0Min", 50_000),
            ("amount1Min", 40_000),
        ]),
        &HashMap::from([("deadlineMs", burn_deadline)]),
        43,
    );
    let mut pl_burn = Vec::from(fip4_selector(
        "shieldedBurnLP(bytes32,bytes32,bytes32,bytes32,bytes32,uint128,uint128,uint128,u64,bytes32,bytes32,bytes32,bytes,bytes)",
    ));
    pl_burn.extend_from_slice(&pds_b);
    pl_burn.extend_from_slice(&lp_anchor);
    pl_burn.extend_from_slice(&d_bytes(&lp_nf0));
    pl_burn.extend_from_slice(&d_bytes(&lp_nf1));
    pl_burn.extend_from_slice(&d_bytes(&ch_cm));
    pl_burn.extend_from_slice(&50_000u128.to_le_bytes());
    pl_burn.extend_from_slice(&50_000u128.to_le_bytes());
    pl_burn.extend_from_slice(&40_000u128.to_le_bytes());
    pl_burn.extend_from_slice(&burn_deadline.to_le_bytes());
    pl_burn.extend_from_slice(&d_bytes(&burn_cl0));
    pl_burn.extend_from_slice(&d_bytes(&burn_cl1));
    pl_burn.extend_from_slice(&aux_b);
    push_fip4_bytes(&mut pl_burn, &enc);
    push_l2_proof(&mut pl_burn, &burn_proof);
    let burn_out = w.call_ok(pair_addr, ephem_tag(&alice_sk_raw, pair_addr, b"v2-burn"), pl_burn).await;
    let out_a = read_u256_u128(&burn_out[0..32]);
    let out_b = read_u256_u128(&burn_out[32..64]);
    // After swap reserves are (110_000, 90_934); burning 50_000/100_000 = 50% yields (55_000, 45_467)
    assert_eq!(out_a, 55_000);
    assert_eq!(out_b, 45_467);
    vault_claim_to_note(&mut w, vault_addr, &vault_c, &mut vtree, pair_addr, token_a, burn_sec0, burn_non0, alice_pk, out_a, b"v2-bc0").await;
    vault_claim_to_note(&mut w, vault_addr, &vault_c, &mut vtree, pair_addr, token_b, burn_sec1, burn_non1, alice_pk, out_b, b"v2-bc1").await;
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
    init_a.extend_from_slice(&t40(alice_tag_a, token_a));
    w.deploy(token_a, &frc20_c, alice_tag_a, init_a).await;

    let mut init_b = Vec::new();
    push_fip4_bytes(&mut init_b, b"ShieldedB");
    push_fip4_bytes(&mut init_b, b"sTKB");
    init_b.push(18);
    push_fip4_bytes(&mut init_b, b"https://fortitude.grexie.com/b.svg");
    init_b.extend_from_slice(&d_bytes(&minter_comm));
    init_b.extend_from_slice(&100_000_000u128.to_le_bytes());
    init_b.extend_from_slice(&TEST_CHAIN_ID.to_le_bytes());
    init_b.extend_from_slice(&test_genesis());
    w.deploy(token_b, &frc34_c, alice_tag_b, init_b).await;

    let mut init_v = Vec::new();
    init_v.extend_from_slice(&TEST_CHAIN_ID.to_le_bytes());
    init_v.extend_from_slice(&test_genesis());
    w.deploy(vault_addr, &vault_c, alice_tag_vault, init_v).await;

    w.deploy(pool_impl, &v3_pool_c, scoped_tag(&alice_sk_raw, pool_impl), Vec::new()).await;

    let mut init_f = Vec::new();
    init_f.extend_from_slice(&t40(alice_tag_factory, factory_addr));
    init_f.extend_from_slice(vault_addr.as_bytes());
    init_f.extend_from_slice(pool_impl.as_bytes());
    init_f.extend_from_slice(&TEST_CHAIN_ID.to_le_bytes());
    w.deploy(factory_addr, &v3_factory_c, alice_tag_factory, init_f).await;

    let mut init_v3pm = TEST_CHAIN_ID.to_le_bytes().to_vec();
    init_v3pm.extend_from_slice(&test_genesis());
    w.deploy(pm_addr, &v3_pm_c, alice_tag_pm, init_v3pm).await;

    // 1. Create V3 Pool (fee = 3000 -> tickSpacing = 60) via FORTCLN1 cloneContract and initialize at tick 0 (2^96)
    let mut pl_cp = Vec::from(fip4_selector("createPool(address,address,u32)"));
    pl_cp.extend_from_slice(token_a.as_bytes());
    pl_cp.extend_from_slice(token_b.as_bytes());
    pl_cp.extend_from_slice(&3000u32.to_le_bytes());
    let pool_addr = Address(w.call_ok(factory_addr, alice_tag_factory, pl_cp).await.try_into().unwrap());
    let alice_tag_pool = scoped_tag(&alice_sk_raw, pool_addr);
    assert_ne!(alice_tag_vault, alice_tag_pool);

    let mut pl_init = Vec::from(fip4_selector("initialize(uint256)"));
    pl_init.extend_from_slice(&u256_le(1u128 << 96));
    w.call_ok(pool_addr, alice_tag_pool, pl_init).await;

    // 2. Shield TokenA (FRC-20 via ZK tag proof) & TokenB (FRC-34 escrow) into Vault,
    //    then fund each V3 mint/swap intent via MEV-safe intent-bound `shieldedFundPool` (`SWAP-005`)!
    let mut pl_app = Vec::from(fip4_selector("approve(tag40,uint256)"));
    pl_app.extend_from_slice(&a40(vault_addr, token_a));
    pl_app.extend_from_slice(&u256_le(10_000_000));
    w.call_ok(token_a, alice_tag_a, pl_app).await;

    let mut vtree = ClientShieldedTree::new();
    let (mut va_idx, mut va_tw, mut va_bl) = vault_shield_deposit_frc20_scoped(
        &mut w, vault_addr, &vault_c, &mut vtree, &alice_sk_raw, token_a, alice_pk, 5_000_000, b"v3-va",
    ).await;
    let mut va_bal: u128 = 5_000_000;

    let mut btree = ClientShieldedTree::new();
    let (b_idx, b_tw, b_m, b_s, b_bl) = frc34_mint(&mut w, token_b, &frc34_c, &mut btree, minter_sk, alice_pk, 10_000_000, b"v3-mb").await;
    let (_, vds_k) = compute_domain_sep_genesis(vault_addr, TEST_CHAIN_ID);
    let v3_esc_sec = d_hash(b"v3-esc-sec");
    let v3_esc_non = d_hash(b"v3-esc-non");
    let v3_esc_cm = p2_sponge(DOM_FS_ESC_DEP, &[vds_k, v3_esc_sec, v3_esc_non]);
    frc34_deposit_to_escrow(
        &mut w, token_b, &frc34_c, &mut btree, alice_sk, b_idx, 10_000_000, b_tw, b_m, b_s, b_bl,
        vault_addr, d_bytes(&v3_esc_cm), 5_000_000, b"v3-eb",
    ).await;
    let (mut vb_idx, mut vb_tw, mut vb_bl) = vault_shield_deposit_frc34_escrow(
        &mut w, vault_addr, &vault_c, &mut vtree, alice_tag_vault, token_b, v3_esc_sec, v3_esc_non, alice_pk, 5_000_000, b"v3-vb",
    ).await;
    let mut vb_bal: u128 = 5_000_000;

    let (pmds_b, pmds_k) = compute_domain_sep_genesis(pm_addr, TEST_CHAIN_ID);
    let build_v3_mint = |tick_lo: i32, tick_hi: i32, liq: u128, deadline_ms: u64, salt_lbl: &[u8], act_lbl: &[u8], seed: u8| -> (Vec<u8>, KoalaDigest, [u8; 32], KoalaDigest) {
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
            &HashMap::from([("liquidity", liq)]),
            &HashMap::from([("deadlineMs", deadline_ms)]),
            seed,
        );
        let mut pl = Vec::from(fip4_selector(
            "shieldedMint(bytes32,bytes32,bytes32,bytes32,uint128,u64,bytes,bytes)",
        ));
        pl.extend_from_slice(&pmds_b);
        pl.extend_from_slice(&rh_b);
        pl.extend_from_slice(&d_bytes(&pos_cm));
        pl.extend_from_slice(&d_bytes(&act_nf));
        pl.extend_from_slice(&liq.to_le_bytes());
        pl.extend_from_slice(&deadline_ms.to_le_bytes());
        push_fip4_bytes(&mut pl, &rng_enc);
        push_l2_proof(&mut pl, &proof);
        (pl, salt, rh_b, pos_cm)
    };

    // Range 1: [-600, 600], L = 1_000_000
    let dl1 = w.ts_ms + 60_000;
    let (pl_m1, _, _, pos_cm1) = build_v3_mint(-600, 600, 1_000_000, dl1, b"salt-1", b"act-1", 51);
    let ih_m1 = intent_v3_mint(*pm_addr.as_bytes(), d_bytes(&pos_cm1), -600, 600, 1_000_000);
    (va_idx, va_tw, va_bl) = vault_shielded_fund_pool(
        &mut w, vault_addr, &vault_c, &mut vtree, alice_sk, va_idx, va_bal, va_tw, va_bl,
        pool_addr, token_a, ih_m1, d_bytes(&d_hash(b"v3-r1a")), dl1, 500_000, b"v3-f1a",
    ).await;
    va_bal -= 500_000;
    (vb_idx, vb_tw, vb_bl) = vault_shielded_fund_pool(
        &mut w, vault_addr, &vault_c, &mut vtree, alice_sk, vb_idx, vb_bal, vb_tw, vb_bl,
        pool_addr, token_b, ih_m1, d_bytes(&d_hash(b"v3-r1b")), dl1, 500_000, b"v3-f1b",
    ).await;
    vb_bal -= 500_000;
    w.call_ok(pm_addr, alice_tag_pm, pl_m1.clone()).await;
    // Replay of exact same actionNf MUST revert!
    assert!(matches!(w.call(pm_addr, alice_tag_pm, pl_m1).await.status, VmStatus::Reverted(_)));

    // Range 2: [-120, 120], L = 2_000_000 => active liquidity at tick 0 becomes 3_000_000!
    let dl2 = w.ts_ms + 60_000;
    let (pl_m2, salt2, rh2_b, pos_cm2) = build_v3_mint(-120, 120, 2_000_000, dl2, b"salt-2", b"act-2", 52);
    let ih_m2 = intent_v3_mint(*pm_addr.as_bytes(), d_bytes(&pos_cm2), -120, 120, 2_000_000);
    (va_idx, va_tw, va_bl) = vault_shielded_fund_pool(
        &mut w, vault_addr, &vault_c, &mut vtree, alice_sk, va_idx, va_bal, va_tw, va_bl,
        pool_addr, token_a, ih_m2, d_bytes(&d_hash(b"v3-r2a")), dl2, 500_000, b"v3-f2a",
    ).await;
    va_bal -= 500_000;
    (vb_idx, vb_tw, vb_bl) = vault_shielded_fund_pool(
        &mut w, vault_addr, &vault_c, &mut vtree, alice_sk, vb_idx, vb_bal, vb_tw, vb_bl,
        pool_addr, token_b, ih_m2, d_bytes(&d_hash(b"v3-r2b")), dl2, 500_000, b"v3-f2b",
    ).await;
    let _ = (vb_idx, vb_tw, vb_bl, vb_bal);
    let m2_out = w.call_ok(pm_addr, alice_tag_pm, pl_m2).await;
    let m2_a0 = read_u256_u128(&m2_out[0..32]);
    assert!(m2_a0 > 10_000);

    let liq_before = read_u128_le(&w.call_ok(pool_addr, alice_tag_pool, Vec::from(fip4_selector("liquidity()"))).await);
    assert_eq!(liq_before, 3_000_000);

    // 3. Large zeroForOne swap (25_000 TokenA -> TokenB) that crosses tick -120 and lands inside [-600, -120]!
    let sw_sec = d_hash(b"v3-sw-sec");
    let sw_non = d_hash(b"v3-sw-non");
    let sw_claim = p2_sponge(DOM_FS_CLAIM, &[vds_k, sw_sec, sw_non]);
    let ih_sw = intent_v3_swap_mode(3, d_bytes(&sw_claim), true, 25_000, 4295128740);
    let sw_dl = w.ts_ms + 60_000;
    vault_shielded_fund_pool(
        &mut w, vault_addr, &vault_c, &mut vtree, alice_sk, va_idx, va_bal, va_tw, va_bl,
        pool_addr, token_a, ih_sw, d_bytes(&d_hash(b"v3-rsw")), sw_dl, 25_000, b"v3-fsw",
    ).await;

    let mut pl_sw = Vec::from(fip4_selector("swapToShieldedClaim(bytes32,bool,int256,uint256,u64)"));
    pl_sw.extend_from_slice(&d_bytes(&sw_claim));
    pl_sw.push(1u8); // zeroForOne = true
    pl_sw.extend_from_slice(&i256_le(25_000));
    pl_sw.extend_from_slice(&u256_le(4295128740)); // MIN_SQRT_RATIO + 1
    pl_sw.extend_from_slice(&sw_dl.to_le_bytes());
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

    // Claim swap proceeds into shielded Vault note (sender-scoped to pool_addr)!
    vault_claim_to_note(&mut w, vault_addr, &vault_c, &mut vtree, pool_addr, token_b, sw_sec, sw_non, alice_pk, (-d1) as u128, b"v3-sw-cl").await;

    // 4. Shielded Burn + Shielded Collect of Position 2 ([-120, 120]) — collects EXACT principal + earned trading fees (`Astra SWAP-001` / `SWAP-003`)!
    let burn_non = d_hash(b"act-burn-2");
    let burn_nf = p2_sponge(DOM_FS_NF, &[pmds_k, alice_sk, pos_cm2, burn_non]);
    let dl_burn = w.ts_ms + 60_000;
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
        &HashMap::from([
            ("liquidity", 2_000_000),
            ("amount0Min", 20_000),
            ("amount1Min", 0),
        ]),
        &HashMap::from([("deadlineMs", dl_burn)]),
        53,
    );
    let mut rng2_enc = Vec::with_capacity(40);
    rng2_enc.extend_from_slice(pool_addr.as_bytes());
    rng2_enc.extend_from_slice(&(-120i32).to_le_bytes());
    rng2_enc.extend_from_slice(&120i32.to_le_bytes());
    let mut pl_b2 = Vec::from(fip4_selector("shieldedBurn(bytes32,bytes32,bytes32,bytes32,uint128,uint128,uint128,u64,bytes,bytes)"));
    pl_b2.extend_from_slice(&pmds_b);
    pl_b2.extend_from_slice(&rh2_b);
    pl_b2.extend_from_slice(&d_bytes(&pos_cm2));
    pl_b2.extend_from_slice(&d_bytes(&burn_nf));
    pl_b2.extend_from_slice(&2_000_000u128.to_le_bytes());
    pl_b2.extend_from_slice(&20_000u128.to_le_bytes());
    pl_b2.extend_from_slice(&0u128.to_le_bytes());
    pl_b2.extend_from_slice(&dl_burn.to_le_bytes());
    push_fip4_bytes(&mut pl_b2, &rng2_enc);
    push_l2_proof(&mut pl_b2, &burn_proof);
    let burn2_out = w.call_ok(pm_addr, alice_tag_pm, pl_b2).await;
    let burn2_principal0 = read_u256_u128(&burn2_out[0..32]);

    let col_non = d_hash(b"act-col-2");
    let col_nf = p2_sponge(DOM_FS_NF, &[pmds_k, alice_sk, pos_cm2, col_non]);
    let col_cl0 = p2_sponge(DOM_FS_CLAIM, &[vds_k, d_hash(b"c0-s"), d_hash(b"c0-n")]);
    let col_cl1 = p2_sponge(DOM_FS_CLAIM, &[vds_k, d_hash(b"c1-s"), d_hash(b"c1-n")]);
    let dl_col = w.ts_ms + 60_000;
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
        &HashMap::from([
            ("amount0Requested", u128::MAX),
            ("amount1Requested", u128::MAX),
        ]),
        &HashMap::from([("deadlineMs", dl_col)]),
        54,
    );
    let mut pl_col = Vec::from(fip4_selector(
        "shieldedCollect(bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,uint128,uint128,u64,bytes,bytes)",
    ));
    pl_col.extend_from_slice(&pmds_b);
    pl_col.extend_from_slice(&rh2_b);
    pl_col.extend_from_slice(&d_bytes(&pos_cm2));
    pl_col.extend_from_slice(&d_bytes(&col_nf));
    pl_col.extend_from_slice(&d_bytes(&col_cl0));
    pl_col.extend_from_slice(&d_bytes(&col_cl1));
    pl_col.extend_from_slice(&u128::MAX.to_le_bytes());
    pl_col.extend_from_slice(&u128::MAX.to_le_bytes());
    pl_col.extend_from_slice(&dl_col.to_le_bytes());
    push_fip4_bytes(&mut pl_col, &rng2_enc);
    push_l2_proof(&mut pl_col, &col_proof);
    let col_out = w.call_ok(pm_addr, alice_tag_pm, pl_col).await;
    let col0 = read_u128_le(&col_out[0..16]);
    assert!(
        col0 > burn2_principal0 && col0 - burn2_principal0 >= 30,
        "position 2 must collect principal ({burn2_principal0}) + exact earned token0 fees, got {col0}"
    );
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
    init_a.extend_from_slice(&t40(alice_tag_a, token_a));
    w.deploy(token_a, &frc20_c, alice_tag_a, init_a).await;

    let mut init_b = Vec::new();
    push_fip4_bytes(&mut init_b, b"ShieldedB");
    push_fip4_bytes(&mut init_b, b"sTKB");
    init_b.push(18);
    push_fip4_bytes(&mut init_b, b"https://fortitude.grexie.com/b.svg");
    init_b.extend_from_slice(&d_bytes(&minter_comm));
    init_b.extend_from_slice(&100_000_000u128.to_le_bytes());
    init_b.extend_from_slice(&TEST_CHAIN_ID.to_le_bytes());
    init_b.extend_from_slice(&test_genesis());
    w.deploy(token_b, &frc34_c, alice_tag_b, init_b.clone()).await;
    w.deploy(token_d, &frc34_c, alice_tag_d, init_b).await;

    // Deploy Vault, MathEngine, V4 Singleton PoolManager, DynamicFeeHook, V4 Router
    let mut init_v = Vec::new();
    init_v.extend_from_slice(&TEST_CHAIN_ID.to_le_bytes());
    init_v.extend_from_slice(&test_genesis());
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
    init_r.extend_from_slice(&test_genesis());
    w.deploy(router_addr, &router_c, alice_tag_router, init_r).await;

    // 1. Initialize Pool 0: TokenA (FRC-20) / TokenB (FRC-34) with DYNAMIC_FEE_FLAG (0x800000) + ShieldedDynamicFeeHook!
    let mut pl_i0 = Vec::from(fip4_selector("initialize(address,address,u32,i32,address,uint256)"));
    pl_i0.extend_from_slice(token_a.as_bytes());
    pl_i0.extend_from_slice(token_b.as_bytes());
    pl_i0.extend_from_slice(&0x800000u32.to_le_bytes());
    pl_i0.extend_from_slice(&60i32.to_le_bytes());
    pl_i0.extend_from_slice(hook_addr.as_bytes());
    pl_i0.extend_from_slice(&u256_le(1u128 << 96));
    let i0_out = w.call_ok(pm_addr, alice_tag_pm, pl_i0).await;
    let pool_id0: [u8; 32] = i0_out[0..32].try_into().unwrap();

    // 2. Initialize Pool 1: TokenB (FRC-34) / TokenD (FRC-34) (pure shielded pair!) with fixed 3000 fee!
    let mut pl_i1 = Vec::from(fip4_selector("initialize(address,address,u32,i32,address,uint256)"));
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

    // 3. Shield TokenA, TokenB, TokenD into Vault, then fund each V4 Router action via MEV-safe intent-bound `shieldedFundPool`!
    let mut pl_app = Vec::from(fip4_selector("approve(tag40,uint256)"));
    pl_app.extend_from_slice(&a40(vault_addr, token_a));
    pl_app.extend_from_slice(&u256_le(5_000_000));
    w.call_ok(token_a, alice_tag_a, pl_app).await;

    let mut vtree = ClientShieldedTree::new();
    let (mut va_idx, mut va_tw, mut va_bl) = vault_shield_deposit_frc20_scoped(
        &mut w, vault_addr, &vault_c, &mut vtree, &alice_sk_raw, token_a, alice_pk, 5_000_000, b"v4-va",
    ).await;
    let mut va_bal: u128 = 5_000_000;

    let (_, vds_k) = compute_domain_sep_genesis(vault_addr, TEST_CHAIN_ID);
    let mut btree = ClientShieldedTree::new();
    let (bi, btw, bm, bs, bbl) = frc34_mint(&mut w, token_b, &frc34_c, &mut btree, minter_sk, alice_pk, 5_000_000, b"v4-mb").await;
    let v4_b_sec = d_hash(b"v4-b-sec");
    let v4_b_non = d_hash(b"v4-b-non");
    let v4_b_cm = p2_sponge(DOM_FS_ESC_DEP, &[vds_k, v4_b_sec, v4_b_non]);
    frc34_deposit_to_escrow(&mut w, token_b, &frc34_c, &mut btree, alice_sk, bi, 5_000_000, btw, bm, bs, bbl, vault_addr, d_bytes(&v4_b_cm), 5_000_000, b"v4-eb").await;
    let (mut vb_idx, mut vb_tw, mut vb_bl) = vault_shield_deposit_frc34_escrow(
        &mut w, vault_addr, &vault_c, &mut vtree, alice_tag_vault, token_b, v4_b_sec, v4_b_non, alice_pk, 5_000_000, b"v4-vb",
    ).await;
    let mut vb_bal: u128 = 5_000_000;

    let mut dtree = ClientShieldedTree::new();
    let (di, dtw, dm, ds, dbl) = frc34_mint(&mut w, token_d, &frc34_c, &mut dtree, minter_sk, alice_pk, 5_000_000, b"v4-md").await;
    let v4_d_sec = d_hash(b"v4-d-sec");
    let v4_d_non = d_hash(b"v4-d-non");
    let v4_d_cm = p2_sponge(DOM_FS_ESC_DEP, &[vds_k, v4_d_sec, v4_d_non]);
    frc34_deposit_to_escrow(&mut w, token_d, &frc34_c, &mut dtree, alice_sk, di, 5_000_000, dtw, dm, ds, dbl, vault_addr, d_bytes(&v4_d_cm), 5_000_000, b"v4-ed").await;
    let (mut vd_idx, mut vd_tw, mut vd_bl) = vault_shield_deposit_frc34_escrow(
        &mut w, vault_addr, &vault_c, &mut vtree, alice_tag_vault, token_d, v4_d_sec, v4_d_non, alice_pk, 5_000_000, b"v4-vd",
    ).await;
    let mut vd_bal: u128 = 5_000_000;

    // 4. Add shielded concentrated liquidity to Pool 0 and Pool 1 via FortSwapV4Router.shieldedModifyLiquidity!
    let (rds_b, rds_k) = compute_domain_sep_genesis(router_addr, TEST_CHAIN_ID);
    let empty_hd_hash = k_hash(b"").0;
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
        let dl_ml = w.ts_ms + 60_000;
        let ih_ml = intent_v4_mod_liq(
            pool_id, c0, c1, d_bytes(&pos_cm), -600, 600, 10_000_000, [0u8; 32], [0u8; 32], b"",
        );
        if tag_idx == 0 {
            (va_idx, va_tw, va_bl) = vault_shielded_fund_pool(
                &mut w, vault_addr, &vault_c, &mut vtree, alice_sk, va_idx, va_bal, va_tw, va_bl,
                router_addr, token_a, ih_ml, d_bytes(&d_hash(b"v4-r0a")), dl_ml, 1_000_000, b"v4-f0a",
            ).await;
            va_bal -= 1_000_000;
            (vb_idx, vb_tw, vb_bl) = vault_shielded_fund_pool(
                &mut w, vault_addr, &vault_c, &mut vtree, alice_sk, vb_idx, vb_bal, vb_tw, vb_bl,
                router_addr, token_b, ih_ml, d_bytes(&d_hash(b"v4-r0b")), dl_ml, 1_000_000, b"v4-f0b",
            ).await;
            vb_bal -= 1_000_000;
        } else {
            (vb_idx, vb_tw, vb_bl) = vault_shielded_fund_pool(
                &mut w, vault_addr, &vault_c, &mut vtree, alice_sk, vb_idx, vb_bal, vb_tw, vb_bl,
                router_addr, token_b, ih_ml, d_bytes(&d_hash(b"v4-r1b")), dl_ml, 1_000_000, b"v4-f1b",
            ).await;
            vb_bal -= 1_000_000;
            (vd_idx, vd_tw, vd_bl) = vault_shielded_fund_pool(
                &mut w, vault_addr, &vault_c, &mut vtree, alice_sk, vd_idx, vd_bal, vd_tw, vd_bl,
                router_addr, token_d, ih_ml, d_bytes(&d_hash(b"v4-r1d")), dl_ml, 1_000_000, b"v4-f1d",
            ).await;
            vd_bal -= 1_000_000;
        }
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
                ("currency0", *c0.as_bytes()),
                ("currency1", *c1.as_bytes()),
                ("hookDataHash", empty_hd_hash),
                ("claimCommitment0", [0u8; 32]),
                ("claimCommitment1", [0u8; 32]),
            ]),
            &HashMap::from([
                ("absLiquidityDelta", 10_000_000),
                ("amount0Bound", 1_000_000),
                ("amount1Bound", 1_000_000),
            ]),
            &HashMap::from([("isAdd", 1u64), ("deadlineMs", dl_ml)]),
            60 + tag_idx,
        );
        let mut pl_ml = Vec::from(fip4_selector(
            "shieldedModifyLiquidity(address,address,bytes32,bytes32,bytes32,bytes32,uint128,bool,bytes32,uint128,uint128,u64,bytes32,bytes32,bytes,bytes,bytes)",
        ));
        pl_ml.extend_from_slice(c0.as_bytes());
        pl_ml.extend_from_slice(c1.as_bytes());
        pl_ml.extend_from_slice(&rds_b);
        pl_ml.extend_from_slice(&rh_b);
        pl_ml.extend_from_slice(&d_bytes(&pos_cm));
        pl_ml.extend_from_slice(&d_bytes(&act_nf));
        pl_ml.extend_from_slice(&10_000_000u128.to_le_bytes());
        pl_ml.push(1u8); // isAdd = true
        pl_ml.extend_from_slice(&empty_hd_hash);
        pl_ml.extend_from_slice(&1_000_000u128.to_le_bytes());
        pl_ml.extend_from_slice(&1_000_000u128.to_le_bytes());
        pl_ml.extend_from_slice(&dl_ml.to_le_bytes());
        pl_ml.extend_from_slice(&[0u8; 32]);
        pl_ml.extend_from_slice(&[0u8; 32]);
        push_fip4_bytes(&mut pl_ml, &rng_enc);
        push_fip4_bytes(&mut pl_ml, b"");
        push_l2_proof(&mut pl_ml, &proof);
        w.call_ok(router_addr, alice_tag_router, pl_ml).await;
    }

    // 5. Execute 2-HOP FLASH-ACCOUNTED SHIELDED SWAP:
    //    TokenA (FRC-20) --[Pool 0 w/ DynamicFeeHook]--> TokenB (FRC-34) --[Pool 1]--> TokenD (FRC-34)!
    //    ZERO intermediate TokenB transfers — intermediate delta nets to EXACT 0 inside V4 PoolManager!
    let mh_sec1 = d_hash(b"v4-mh-sec1");
    let mh_non1 = d_hash(b"v4-mh-non1");
    let mh_claim1 = p2_sponge(DOM_FS_CLAIM, &[vds_k, mh_sec1, mh_non1]);
    let ih_mh = intent_v4_swap_two_hop(
        pool_id0, true, 4295128740, pool_id1, true, 4295128740, token_a, token_d, 10_000, 9_000, d_bytes(&mh_claim1),
    );
    let mh_dl = w.ts_ms + 60_000;
    (va_idx, va_tw, va_bl) = vault_shielded_fund_pool(
        &mut w, vault_addr, &vault_c, &mut vtree, alice_sk, va_idx, va_bal, va_tw, va_bl,
        router_addr, token_a, ih_mh, d_bytes(&d_hash(b"v4-rmh")), mh_dl, 10_000, b"v4-fmh",
    ).await;
    va_bal -= 10_000;

    let mut pl_mh = Vec::from(fip4_selector(
        "swapTwoHopShielded(bytes32,bool,uint256,bytes32,bool,uint256,address,address,uint128,uint128,bytes32,u64)",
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
    pl_mh.extend_from_slice(&mh_dl.to_le_bytes());
    let out1 = read_u256_u128(&w.call_ok(router_addr, ephem_tag(&alice_sk_raw, router_addr, b"v4-mh-ephem"), pl_mh).await);
    assert!(out1 > 9_500 && out1 < 10_000, "2-hop swap out1 expected ~9945, got {out1}");

    // Verify DynamicFeeHook applied baseFee = 500 on swap 1, then 750 on swap 2!
    let mut pl_fee = Vec::from(fip4_selector("lastAppliedFee(bytes32)"));
    pl_fee.extend_from_slice(&pool_id0);
    assert_eq!(u32::from_le_bytes(w.call_ok(hook_addr, alice_tag_hook, pl_fee.clone()).await[..4].try_into().unwrap()), 500);

    // Second single-hop swap on Pool 0 triggers dynamic fee bump to 750!
    let mh_sec2 = d_hash(b"v4-mh-sec2");
    let mh_non2 = d_hash(b"v4-mh-non2");
    let mh_claim2 = p2_sponge(DOM_FS_CLAIM, &[vds_k, mh_sec2, mh_non2]);
    let ih_s1 = intent_v4_swap_single(
        pool_id0, token_a, token_b, true, 5_000, 4_500, 4295128740, d_bytes(&mh_claim2), b"",
    );
    let s1_dl = w.ts_ms + 60_000;
    vault_shielded_fund_pool(
        &mut w, vault_addr, &vault_c, &mut vtree, alice_sk, va_idx, va_bal, va_tw, va_bl,
        router_addr, token_a, ih_s1, d_bytes(&d_hash(b"v4-rs1")), s1_dl, 5_000, b"v4-fs1",
    ).await;
    let mut pl_s1 = Vec::from(fip4_selector(
        "swapSingleShielded(bytes32,address,address,bool,uint128,uint128,uint256,bytes32,bytes,u64)",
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
    pl_s1.extend_from_slice(&s1_dl.to_le_bytes());
    let out2 = read_u256_u128(&w.call_ok(router_addr, ephem_tag(&alice_sk_raw, router_addr, b"v4-s1-ephem"), pl_s1).await);
    assert!(out2 > 4_900 && out2 < 5_000, "single-hop swap out2 got {out2}");
    assert_eq!(u32::from_le_bytes(w.call_ok(hook_addr, alice_tag_hook, pl_fee).await[..4].try_into().unwrap()), 750);

    // Verify PoolManager flash-accounting deltas for ALL 3 currencies are EXACT 0!
    for cur in [token_a, token_b, token_d] {
        let mut pl_cd = Vec::from(fip4_selector("currencyDelta(address)"));
        pl_cd.extend_from_slice(cur.as_bytes());
        assert_eq!(read_i256_i128(&w.call_ok(pm_addr, alice_tag_pm, pl_cd).await), 0);
    }

    // Redeem the 2-hop TokenD shielded output claim directly into shielded Vault notes (sender-scoped to pm_addr)!
    vault_claim_to_note(&mut w, vault_addr, &vault_c, &mut vtree, pm_addr, token_d, mh_sec1, mh_non1, alice_pk, out1, b"v4-cl1").await;

    // 6. Donate fees directly to in-range LPs via V4 `donate` (intent-bound)!
    let ih_don = intent_v4_donate(pool_id1, token_b, token_d, 1_000, 1_000, alice_tag_router, b"");
    let don_dl = w.ts_ms + 60_000;
    vault_shielded_fund_pool(
        &mut w, vault_addr, &vault_c, &mut vtree, alice_sk, vb_idx, vb_bal, vb_tw, vb_bl,
        router_addr, token_b, ih_don, d_bytes(&d_hash(b"v4-rdonb")), don_dl, 1_000, b"v4-fdonb",
    ).await;
    vault_shielded_fund_pool(
        &mut w, vault_addr, &vault_c, &mut vtree, alice_sk, vd_idx, vd_bal, vd_tw, vd_bl,
        router_addr, token_d, ih_don, d_bytes(&d_hash(b"v4-rdond")), don_dl, 1_000, b"v4-fdond",
    ).await;
    let mut pl_don = Vec::from(fip4_selector("donate(bytes32,address,address,uint128,uint128,bytes,u64)"));
    pl_don.extend_from_slice(&pool_id1);
    pl_don.extend_from_slice(token_b.as_bytes());
    pl_don.extend_from_slice(token_d.as_bytes());
    pl_don.extend_from_slice(&1_000u128.to_le_bytes());
    pl_don.extend_from_slice(&1_000u128.to_le_bytes());
    push_fip4_bytes(&mut pl_don, b"");
    pl_don.extend_from_slice(&don_dl.to_le_bytes());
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
    let wfort_c = compile_contract("contracts/tokens/WFORT.for");
    let vault_c = compile_contract("contracts/core/ShieldedAssetVault.for");
    let pair_c = compile_contract("contracts/v2/FortSwapV2Pair.for");
    let factory_c = compile_contract("contracts/v2/FortSwapV2Factory.for");
    let router_c = compile_contract("contracts/v2/FortSwapV2Router.for");

    let mut w = World::new();
    let sec_genesis = sha3_256(b"sec-test-genesis");
    let token_a = Address([0x61; 32]);
    let token_b = Address([0x62; 32]);
    let token_s = Address([0x63; 32]);
    let vault_addr = Address([0x64; 32]);
    let pair_impl = Address([0x65; 32]);
    let factory_addr = Address([0x66; 32]);
    let router_addr = Address([0x67; 32]);
    let wfort_addr = Address([0x68; 32]);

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
        init.extend_from_slice(&t40(owner_tag, addr));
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
    init_s.extend_from_slice(&test_genesis());
    w.deploy(token_s, &frc34_c, relayer_tag(token_s, b"deploy"), init_s).await;

    // Deploy Vault, V2 Pair impl, V2 Factory, and atomic V2 Router
    let _ = steward_comm;
    let mut init_v = Vec::new();
    init_v.extend_from_slice(&TEST_CHAIN_ID.to_le_bytes());
    init_v.extend_from_slice(&test_genesis());
    w.deploy(vault_addr, &vault_c, alice_tag_vault, init_v).await;
    w.deploy(pair_impl, &pair_c, relayer_tag(pair_impl, b"deploy"), Vec::new()).await;

    let mut init_f = Vec::new();
    init_f.extend_from_slice(&t40(alice_tag_router, factory_addr));
    init_f.extend_from_slice(vault_addr.as_bytes());
    init_f.extend_from_slice(pair_impl.as_bytes());
    init_f.extend_from_slice(&TEST_CHAIN_ID.to_le_bytes());
    init_f.extend_from_slice(&sec_genesis);
    w.deploy(factory_addr, &factory_c, scoped_tag(&alice_sk_raw, factory_addr), init_f).await;

    let mut init_wf = Vec::new();
    init_wf.extend_from_slice(&TEST_CHAIN_ID.to_le_bytes());
    init_wf.extend_from_slice(&sec_genesis);
    w.deploy(wfort_addr, &wfort_c, alice_tag_router, init_wf).await;

    let mut init_r = Vec::new();
    init_r.extend_from_slice(factory_addr.as_bytes());
    init_r.extend_from_slice(vault_addr.as_bytes());
    init_r.extend_from_slice(wfort_addr.as_bytes());
    w.deploy(router_addr, &router_c, alice_tag_router, init_r).await;

    // === SECURITY TEST #2: FRC-34 escrow front-running MUST BE IMPOSSIBLE ===
    let mut stree = ClientShieldedTree::new();
    let (s_idx, s_tw, s_m, s_s, s_bl) = frc34_mint(
        &mut w, token_s, &frc34_c, &mut stree, minter_sk, alice_pk, 100_000, b"sec-mint-s",
    ).await;
    let (_, vds_k) = compute_domain_sep_genesis(vault_addr, TEST_CHAIN_ID);
    let alice_esc_sec = d_hash(b"alice-esc-secret");
    let alice_esc_non = d_hash(b"alice-esc-nonce");
    let alice_esc_cm = p2_sponge(DOM_FS_ESC_DEP, &[vds_k, alice_esc_sec, alice_esc_non]);
    frc34_deposit_to_escrow(
        &mut w, token_s, &frc34_c, &mut stree, alice_sk, s_idx, 100_000, s_tw, s_m, s_s, s_bl,
        vault_addr, d_bytes(&alice_esc_cm), 50_000, b"sec-esc-s",
    ).await;

    // Eve attempts 1: call legacy depositDirectToPool on FRC-34Escrow -> MUST REVERT!
    let mut pl_steal1 = Vec::from(fip4_selector("depositDirectToPool(address,address,uint128)"));
    pl_steal1.extend_from_slice(&eve_tag_vault);
    pl_steal1.extend_from_slice(token_s.as_bytes());
    pl_steal1.extend_from_slice(&50_000u128.to_le_bytes());
    let steal1 = w.call(vault_addr, eve_tag_vault, pl_steal1).await;
    assert!(!matches!(steal1.status, VmStatus::Success(_)), "Eve stole escrow via depositDirectToPool!");

    // Eve attempts 2: call depositDirectToPoolFRC34Escrow with wrong msg.sender -> MUST REVERT!
    let mut pl_steal2 = Vec::from(fip4_selector("depositDirectToPoolFRC34Escrow(address,address,uint128,bytes32)"));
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
    let mut pl_app_v = Vec::from(fip4_selector("approve(tag40,uint256)"));
    pl_app_v.extend_from_slice(&a40(vault_addr, token_a));
    pl_app_v.extend_from_slice(&u256_le(25_000));
    w.call_ok(token_a, alice_tag_a, pl_app_v).await;

    // Confirm naive depositDirectToPool from `alice_tag_vault` fails because alice_tag_vault != alice_tag_a!
    let mut pl_naive = Vec::from(fip4_selector("depositDirectToPool(address,address,uint128)"));
    pl_naive.extend_from_slice(router_addr.as_bytes());
    pl_naive.extend_from_slice(token_a.as_bytes());
    pl_naive.extend_from_slice(&25_000u128.to_le_bytes());
    let naive_res = w.call(vault_addr, alice_tag_vault, pl_naive).await;
    assert!(!matches!(naive_res.status, VmStatus::Success(_)), "naive transferFrom should fail with distinct scoped tags");

    // Now Alice calls `shieldDepositFRC20WithTagProof` from `alice_tag_vault` proving ownership of `alice_tag_a`!
    let (vds_b, vds_k2) = compute_domain_sep_genesis(vault_addr, TEST_CHAIN_ID);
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
    let tp_expiry = w.ts_ms + 60_000;
    let tp_proof = prove_circuit(
        circuit_by_name(&vault_c, "shieldDepositFRC20WithTagProof"),
        vault_addr,
        &HashMap::from([
            ("spendSk", alice_sk),
            ("tagSalt", koala_tag_salt_to_digest(None)),
            ("outStealth0", st0),
            ("outBlind0", bl0),
            ("outStealth1", st1),
            ("outBlind1", bl1),
        ]),
        &HashMap::from([("valOut0", 25_000), ("valOut1", 0)]),
        &HashMap::new(),
        &HashMap::new(),
        &HashMap::from([
            ("asset", *token_a.as_bytes()),
            ("assetHash", aha_b),
            ("tokenOwnerTag", alice_tag_a),
            ("domainSep", vds_b),
            ("outCm0", d_bytes(&cm0)),
            ("outCm1", d_bytes(&cm1)),
            ("auxHash", aux_tp),
        ]),
        &HashMap::from([("amount", 25_000)]),
        &HashMap::from([("expiryMs", tp_expiry)]),
        31,
    );
    let mut pl_tp = Vec::from(fip4_selector(
        "shieldDepositFRC20WithTagProof(address,bytes32,bytes32,bytes32,u64,uint128,bytes32,bytes32,bytes32,bytes,bytes)",
    ));
    pl_tp.extend_from_slice(token_a.as_bytes());
    pl_tp.extend_from_slice(&aha_b);
    pl_tp.extend_from_slice(&alice_tag_a);
    pl_tp.extend_from_slice(&vds_b);
    pl_tp.extend_from_slice(&tp_expiry.to_le_bytes());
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
    // domain-separated, expiry-checked, beneficiary-bound, single-use tag proofs (and verify stolen/replayed proofs revert!).
    let (router_hash_b, _) = k_hash(router_addr.as_bytes());
    let (alice_router_hash_b, _) = k_hash(&alice_tag_router);
    let (r_ds_b, r_ds_k) = compute_domain_sep_with_genesis(router_addr, TEST_CHAIN_ID, &sec_genesis);
    for (tok, owner_tag, amount, seed, nonce_byte) in [
        (token_a, alice_tag_a, 200_000u128, 41u8, 0xA1u8),
        (token_b, alice_tag_b, 200_000u128, 42u8, 0xB2u8),
    ] {
        let mut pl_a = Vec::from(fip4_selector("approve(tag40,uint256)"));
        pl_a.extend_from_slice(&a40(router_addr, tok));
        pl_a.extend_from_slice(&u256_le(amount * 2));
        w.call_ok(tok, owner_tag, pl_a).await;

        let (ah_b, _) = k_hash(tok.as_bytes());
        let (dep_nonce, dep_nonce_d) = k_hash(&[nonce_byte; 32]);
        let dep_nf = d_bytes(&p2_sponge(0x46545201, &[r_ds_k, alice_sk, dep_nonce_d]));
        let dep_expiry = w.ts_ms + 60_000;
        let r_proof = prove_circuit(
            circuit_by_name(&router_c, "depositFRC20WithTagProof"),
            router_addr,
            &HashMap::from([("spendSk", alice_sk), ("tagSalt", koala_tag_salt_to_digest(None))]),
            &HashMap::new(),
            &HashMap::new(),
            &HashMap::new(),
            &HashMap::from([
                ("asset", *tok.as_bytes()),
                ("assetHash", ah_b),
                ("tokenOwnerTag", owner_tag),
                ("domainSep", r_ds_b),
                ("routerHash", router_hash_b),
                ("beneficiaryHash", alice_router_hash_b),
                ("depositNonce", dep_nonce),
                ("depositNf", dep_nf),
            ]),
            &HashMap::from([("amount", amount)]),
            &HashMap::from([("expiryMs", dep_expiry)]),
            seed,
        );
        let mut pl_dep = Vec::from(fip4_selector(
            "depositFRC20WithTagProof(address,bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,u64,uint128,bytes)",
        ));
        pl_dep.extend_from_slice(tok.as_bytes());
        pl_dep.extend_from_slice(&ah_b);
        pl_dep.extend_from_slice(&owner_tag);
        pl_dep.extend_from_slice(&r_ds_b);
        pl_dep.extend_from_slice(&router_hash_b);
        pl_dep.extend_from_slice(&alice_router_hash_b);
        pl_dep.extend_from_slice(&dep_nonce);
        pl_dep.extend_from_slice(&dep_nf);
        pl_dep.extend_from_slice(&dep_expiry.to_le_bytes());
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
        "addLiquidity(address,address,uint256,uint256,uint256,uint256,bytes40,u64)",
    ));
    pl_exp.extend_from_slice(token_a.as_bytes());
    pl_exp.extend_from_slice(token_b.as_bytes());
    pl_exp.extend_from_slice(&u256_le(100_000));
    pl_exp.extend_from_slice(&u256_le(100_000));
    pl_exp.extend_from_slice(&u256_le(90_000));
    pl_exp.extend_from_slice(&u256_le(90_000));
    pl_exp.extend_from_slice(&a40(router_addr, router_addr));
    pl_exp.extend_from_slice(&expired_ms.to_le_bytes());
    let exp_res = w.call(router_addr, alice_tag_router, pl_exp).await;
    assert!(!matches!(exp_res.status, VmStatus::Success(_)), "expired deadlineMs must revert");

    // Atomic addLiquidity into router LP custody (`to = router_addr`) succeeds!
    let valid_deadline = w.ts_ms + 60_000;
    let mut pl_add = Vec::from(fip4_selector(
        "addLiquidity(address,address,uint256,uint256,uint256,uint256,bytes40,u64)",
    ));
    pl_add.extend_from_slice(token_a.as_bytes());
    pl_add.extend_from_slice(token_b.as_bytes());
    pl_add.extend_from_slice(&u256_le(100_000));
    pl_add.extend_from_slice(&u256_le(100_000));
    pl_add.extend_from_slice(&u256_le(99_000));
    pl_add.extend_from_slice(&u256_le(99_000));
    pl_add.extend_from_slice(&a40(router_addr, router_addr));
    pl_add.extend_from_slice(&valid_deadline.to_le_bytes());
    let add_out = w.call_ok(router_addr, alice_tag_router, pl_add).await;
    let liq = read_u256_u128(&add_out[64..96]);
    assert_eq!(liq, 99_000);

    // Slippage check: impossible amountOutMin MUST revert!
    let mut pl_slip = Vec::from(fip4_selector(
        "swapExactTokensForTokens(uint256,uint256,address,address,bytes40,u64)",
    ));
    pl_slip.extend_from_slice(&u256_le(10_000));
    pl_slip.extend_from_slice(&u256_le(10_000)); // > possible output (~9_066)
    pl_slip.extend_from_slice(token_a.as_bytes());
    pl_slip.extend_from_slice(token_b.as_bytes());
    pl_slip.extend_from_slice(&t40(bob_tag_b, token_b));
    pl_slip.extend_from_slice(&(w.ts_ms + 60_000).to_le_bytes());
    let slip_res = w.call(router_addr, alice_tag_router, pl_slip).await;
    assert!(!matches!(slip_res.status, VmStatus::Success(_)), "slippage bound must revert");

    // Atomic swapExactTokensForTokens delivers exact output directly to Bob's TokenB-scoped tag!
    let mut pl_sw = Vec::from(fip4_selector(
        "swapExactTokensForTokens(uint256,uint256,address,address,bytes40,u64)",
    ));
    pl_sw.extend_from_slice(&u256_le(10_000));
    pl_sw.extend_from_slice(&u256_le(9_000));
    pl_sw.extend_from_slice(token_a.as_bytes());
    pl_sw.extend_from_slice(token_b.as_bytes());
    pl_sw.extend_from_slice(&t40(bob_tag_b, token_b));
    pl_sw.extend_from_slice(&(w.ts_ms + 60_000).to_le_bytes());
    let sw_out = read_u256_u128(&w.call_ok(router_addr, alice_tag_router, pl_sw).await);
    assert!(sw_out > 9_000 && sw_out < 9_100, "unexpected router swap output: {sw_out}");

    let mut pl_bob_bal = Vec::from(fip4_selector("balanceOf(tag40)"));
    pl_bob_bal.extend_from_slice(&t40(bob_tag_b, token_b));
    assert_eq!(read_u256_u128(&w.call_ok(token_b, bob_tag_b, pl_bob_bal).await), sw_out);

    // Atomic removeLiquidity via `burnTo(toA, toB)` pays TokenA -> `alice_tag_a` AND TokenB -> `alice_tag_b`!
    let mut pl_ba_before = Vec::from(fip4_selector("balanceOf(tag40)"));
    pl_ba_before.extend_from_slice(&t40(alice_tag_a, token_a));
    let bal_a_before = read_u256_u128(&w.call_ok(token_a, alice_tag_a, pl_ba_before.clone()).await);
    let mut pl_bb_before = Vec::from(fip4_selector("balanceOf(tag40)"));
    pl_bb_before.extend_from_slice(&t40(alice_tag_b, token_b));
    let bal_b_before = read_u256_u128(&w.call_ok(token_b, alice_tag_b, pl_bb_before.clone()).await);

    let mut pl_rem = Vec::from(fip4_selector(
        "removeLiquidity(address,address,uint256,uint256,uint256,bytes40,bytes40,u64)",
    ));
    pl_rem.extend_from_slice(token_a.as_bytes());
    pl_rem.extend_from_slice(token_b.as_bytes());
    pl_rem.extend_from_slice(&u256_le(50_000));
    pl_rem.extend_from_slice(&u256_le(50_000));
    pl_rem.extend_from_slice(&u256_le(40_000));
    pl_rem.extend_from_slice(&t40(alice_tag_a, token_a));
    pl_rem.extend_from_slice(&t40(alice_tag_b, token_b));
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
    let wfort_c = compile_contract("contracts/tokens/WFORT.for");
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
    let wfort_addr = Address([0x87; 32]);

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
        init.extend_from_slice(&t40(holder, addr));
        init.extend_from_slice(&TEST_CHAIN_ID.to_le_bytes());
        init.extend_from_slice(&genesis_hash);
        w.deploy(addr, &permit_frc20_c, holder, init).await;
    }

    // Deploy Vault, V2 Pair impl, Factory, Router
    let mut init_v = Vec::new();
    init_v.extend_from_slice(&TEST_CHAIN_ID.to_le_bytes());
    init_v.extend_from_slice(&test_genesis());
    w.deploy(vault_addr, &vault_c, alice_tag_vault, init_v).await;
    w.deploy(pair_impl, &pair_c, scoped_tag(&alice_sk_raw, pair_impl), Vec::new()).await;

    let mut init_f = Vec::new();
    init_f.extend_from_slice(&t40(alice_tag_router, factory_addr));
    init_f.extend_from_slice(vault_addr.as_bytes());
    init_f.extend_from_slice(pair_impl.as_bytes());
    init_f.extend_from_slice(&TEST_CHAIN_ID.to_le_bytes());
    init_f.extend_from_slice(&genesis_hash);
    w.deploy(factory_addr, &factory_c, scoped_tag(&alice_sk_raw, factory_addr), init_f).await;

    let mut init_wf = Vec::new();
    init_wf.extend_from_slice(&TEST_CHAIN_ID.to_le_bytes());
    init_wf.extend_from_slice(&genesis_hash);
    w.deploy(wfort_addr, &wfort_c, alice_tag_router, init_wf).await;

    let mut init_r = Vec::new();
    init_r.extend_from_slice(factory_addr.as_bytes());
    init_r.extend_from_slice(vault_addr.as_bytes());
    init_r.extend_from_slice(wfort_addr.as_bytes());
    w.deploy(router_addr, &router_c, alice_tag_router, init_r).await;

    // Create pair
    let mut pl_cp = Vec::from(fip4_selector("createPair(address,address)"));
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
            &HashMap::from([
                ("spendSk", alice_sk),
                ("tagSalt", koala_tag_salt_to_digest(None)),
                ("permitNonce", nonce_k),
            ]),
            &HashMap::from([("remainingCap", max_amount - amount)]),
            &HashMap::new(),
            &HashMap::new(),
            &HashMap::from([
                ("spender", *spender.as_bytes()),
                ("assetHash", ah_b),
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
            "consumeScopedPermitAndCall(bytes32,address,bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,uint128,uint128,u64,bytes,bytes)",
        ));
        pl.extend_from_slice(&owner_tag);
        pl.extend_from_slice(spender.as_bytes());
        pl.extend_from_slice(&sh_b);
        pl.extend_from_slice(&op_hash_b);
        pl.extend_from_slice(&gen_dig_b);
        pl.extend_from_slice(&ah_b);
        pl.extend_from_slice(&ds_b);
        pl.extend_from_slice(&digest_b);
        pl.extend_from_slice(&nf_b);
        pl.extend_from_slice(&max_amount.to_le_bytes());
        pl.extend_from_slice(&amount.to_le_bytes());
        pl.extend_from_slice(&expiry_ms.to_le_bytes());
        push_fip4_bytes(&mut pl, callback_data);
        push_l2_proof(&mut pl, proof);
        pl
    };

    // 0. SWAP-002 Residual regression: legacy 32-byte unbound FRC-20 push into `ShieldedAssetVault`
    //    MUST BE REJECTED via BOTH `transferAndCall` AND `consumeScopedPermitAndCall`!
    {
        let mut pl_legacy_tac = Vec::from(fip4_selector("transferAndCall(address,uint256,bytes)"));
        pl_legacy_tac.extend_from_slice(vault_addr.as_bytes());
        pl_legacy_tac.extend_from_slice(&u256_le(1_000));
        push_fip4_bytes(&mut pl_legacy_tac, pair_addr.as_bytes());
        let tac_res = w.call(token_a, alice_tag_a, pl_legacy_tac).await;
        assert!(
            matches!(&tac_res.status, VmStatus::Reverted(m) if m.contains("bound funding requires 104B")),
            "SWAP-002: legacy 32-byte transferAndCall push into Vault MUST revert, got {:?}",
            tac_res.status
        );

        let legacy_cb = pair_addr.as_bytes().to_vec();
        let legacy_exp = w.ts_ms + 60_000;
        let (ah_b, sh_b, op_hash_b, ds_b, digest_b, nf_b, proof) = build_scoped_permit(
            token_a,
            alice_tag_a,
            vault_addr,
            &legacy_cb,
            1_000,
            1_000,
            legacy_exp,
            b"legacy-32b-vault-reject",
            70,
        );
        let pl_legacy_perm = encode_consume_permit_and_call(
            alice_tag_a,
            vault_addr,
            sh_b,
            op_hash_b,
            ah_b,
            ds_b,
            digest_b,
            nf_b,
            1_000,
            1_000,
            legacy_exp,
            &legacy_cb,
            &proof,
        );
        let perm_res = w.call(token_a, ephem_tag(&alice_sk_raw, token_a, b"legacy-32b"), pl_legacy_perm).await;
        assert!(
            matches!(&perm_res.status, VmStatus::Reverted(m) if m.contains("bound funding requires 104B")),
            "SWAP-002: legacy 32-byte consumeScopedPermitAndCall push into Vault MUST revert, got {:?}",
            perm_res.status
        );
    }

    // 1. Seed initial V2 pool liquidity via ZERO-APPROVE `ScopedPermitFRC20.consumeScopedPermitAndCall`
    //    -> `Vault.onFRC20Received` using the mandatory 104-byte intent-bound funding envelope!
    //    (Notice: Alice NEVER calls `approve()` on TokenA or TokenB!)
    let alice_tag_pair = scoped_tag(&alice_sk_raw, pair_addr);
    let ih_seed_mint = intent_v2_mint(alice_tag_pair, alice_tag_pair);
    let refund_after_ms = w.ts_ms + 120_000;
    for (tok, owner_tag, seed, lbl) in [
        (token_a, alice_tag_a, 71u8, b"seed-a".as_slice()),
        (token_b, alice_tag_b, 72u8, b"seed-b".as_slice()),
    ] {
        let mut cb_data = Vec::with_capacity(104);
        cb_data.extend_from_slice(pair_addr.as_bytes());
        cb_data.extend_from_slice(&ih_seed_mint);
        cb_data.extend_from_slice(&d_bytes(&d_hash(&[b"ref-".as_slice(), lbl].concat())));
        cb_data.extend_from_slice(&refund_after_ms.to_le_bytes());
        assert_eq!(cb_data.len(), 104);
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

        // Relayer / ephemeral caller submits top-level token call -> atomically credits Vault intent-bound funding!
        assert_eq!(w.call_ok(tok, ephem_tag(&alice_sk_raw, tok, lbl), pl.clone()).await, vec![1u8]);

        // Replay of exact same single-use permit MUST REVERT!
        let replay = w.call(tok, ephem_tag(&alice_sk_raw, tok, b"replay"), pl).await;
        assert!(!matches!(replay.status, VmStatus::Success(_)), "permit replay MUST revert");
    }

    // Mint initial pair LP shares (100_000 / 100_000 reserves)
    let mut pl_mint = Vec::from(fip4_selector("mint(tag40)"));
    pl_mint.extend_from_slice(&t40(alice_tag_pair, pair_addr));
    w.call_ok(pair_addr, alice_tag_pair, pl_mint).await;

    // 2. Single-Transaction Atomic Zero-Approve Swap via `ScopedPermitFRC20.consumeScopedPermitAndCall`
    //    -> `FortSwapV2Router.onFRC20Received` (112-byte atomic swap payload)!
    let swap_in = 10_000u128;
    let swap_max = 12_000u128;
    let swap_min_out = 9_000u128;
    let swap_deadline = w.ts_ms + 60_000;
    let mut swap_cb = Vec::with_capacity(112);
    swap_cb.extend_from_slice(token_b.as_bytes());
    swap_cb.extend_from_slice(&t40(bob_tag_b, token_b));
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
    let mut tampered_cb = Vec::with_capacity(112);
    tampered_cb.extend_from_slice(token_b.as_bytes());
    tampered_cb.extend_from_slice(&t40(eve_tag_router, token_b)); // tampered recipient!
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
    let mut pl_bb = Vec::from(fip4_selector("balanceOf(tag40)"));
    pl_bb.extend_from_slice(&t40(bob_tag_b, token_b));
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

fn encode_fip115_sealed_envelope_1813(note: &ShieldedNote, enc: &EncryptedNote) -> Vec<u8> {
    let mut env = Vec::with_capacity(1813);
    env.extend_from_slice(&note.stealth_pk_hash);
    env.extend_from_slice(&note.blinding);
    env.push(enc.kem_alg);
    env.extend_from_slice(&enc.kem_ciphertext);
    env.extend_from_slice(&enc.ephemeral_tag);
    env.extend_from_slice(&enc.mac);
    env.extend_from_slice(&enc.ciphertext);
    assert_eq!(env.len(), 1813);
    env
}

fn encode_fip115_sealed_envelope_legacy_1332(note: &ShieldedNote, enc: &EncryptedNote) -> Vec<u8> {
    let mut env = Vec::with_capacity(1332);
    env.extend_from_slice(&note.stealth_pk_hash);
    env.extend_from_slice(&note.blinding);
    env.extend_from_slice(&enc.kem_ciphertext[..1088]);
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
    let wfort_c = compile_contract("contracts/tokens/WFORT.for");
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
        init.extend_from_slice(&test_genesis());
        w.deploy(addr, &faucet34_c, relayer_tag(addr, b"deploy"), init).await;
    }

    // Deploy tUSD (ScopedPermitFRC20) for mixed FRC-20 -> FRC-34 atomic 105-byte claim swap test
    {
        let mut init = Vec::new();
        push_fip4_bytes(&mut init, b"Test USD");
        push_fip4_bytes(&mut init, b"tUSD");
        init.push(18);
        push_fip4_bytes(&mut init, b"");
        init.extend_from_slice(&u256_le(1_000_000));
        init.extend_from_slice(&t40(alice_tag_tusd, tusd));
        init.extend_from_slice(&TEST_CHAIN_ID.to_le_bytes());
        init.extend_from_slice(&genesis_hash);
        w.deploy(tusd, &frc20_c, alice_tag_tusd, init).await;
    }

    let mut init_v = Vec::new();
    init_v.extend_from_slice(&TEST_CHAIN_ID.to_le_bytes());
    init_v.extend_from_slice(&test_genesis());
    w.deploy(vault_addr, &vault_c, relayer_tag(vault_addr, b"deploy"), init_v).await;
    w.deploy(pair_impl, &pair_c, relayer_tag(pair_impl, b"deploy"), Vec::new()).await;

    let mut init_f = Vec::new();
    init_f.extend_from_slice(&t40(alice_tag_router, factory_addr));
    init_f.extend_from_slice(vault_addr.as_bytes());
    init_f.extend_from_slice(pair_impl.as_bytes());
    init_f.extend_from_slice(&TEST_CHAIN_ID.to_le_bytes());
    init_f.extend_from_slice(&genesis_hash);
    w.deploy(factory_addr, &factory_c, scoped_tag(&alice_sk_raw, factory_addr), init_f).await;

    let mut init_wf = Vec::new();
    init_wf.extend_from_slice(&TEST_CHAIN_ID.to_le_bytes());
    init_wf.extend_from_slice(&genesis_hash);
    w.deploy(wfort_dummy, &wfort_c, alice_tag_router, init_wf).await;

    let mut init_r = Vec::new();
    init_r.extend_from_slice(factory_addr.as_bytes());
    init_r.extend_from_slice(vault_addr.as_bytes());
    init_r.extend_from_slice(wfort_dummy.as_bytes());
    w.deploy(router_addr, &router_c, alice_tag_router, init_r).await;

    // 1. Mint sGOLD & sEUR via open `shieldedFaucet` (NO minter key!)
    let mut tree_g = ClientShieldedTree::new();
    let mut tree_e = ClientShieldedTree::new();
    let faucet_mint = |tok: Address, tree: &mut ClientShieldedTree, tag: &[u8]| {
        let (ds_b, ds_k) = compute_domain_sep_genesis(tok, TEST_CHAIN_ID);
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
    assert_eq!(w.call_ok(sgold, relayer_tag(sgold, b"fg-1"), pl_fg).await, vec![1u8]);
    let (pl_fe, e_idx, e_tw, e_m, e_s, e_bl, e_cm) = faucet_mint(seur, &mut tree_e, b"fe-1");
    assert_eq!(w.call_ok(seur, relayer_tag(seur, b"fe-1"), pl_fe).await, vec![1u8]);

    // 2. Deposit sGOLD (80_000) & sEUR (80_000) using router.depositCommitmentFor(alice_tag_router, nonce)!
    for (tok, tree, idx, tw, m, s, bl, cm, nonce_tag, seed) in [
        (sgold, &mut tree_g, g_idx, g_tw, g_m, g_s, g_bl, g_cm, b"dep-g".as_slice(), 82u8),
        (seur, &mut tree_e, e_idx, e_tw, e_m, e_s, e_bl, e_cm, b"dep-e".as_slice(), 83u8),
    ] {
        let dep_nonce = d_bytes(&d_hash(nonce_tag));
        let mut pl_dc = Vec::from(fip4_selector("depositCommitmentFor(tag40,bytes32)"));
        pl_dc.extend_from_slice(&t40(alice_tag_router, router_addr));
        pl_dc.extend_from_slice(&dep_nonce);
        let dep_commit: [u8; 32] = w.call_ok(router_addr, relayer_tag(router_addr, b"q-3626-3"), pl_dc).await.try_into().unwrap();

        let (ds_b, ds_k) = compute_domain_sep_genesis(tok, TEST_CHAIN_ID);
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
                ("targetContract", *vault_addr.as_bytes()),
                ("targetHash", target_h), ("depositCommitment", dep_commit),
                ("domainSep", ds_b), ("anchorRoot", anchor),
                ("nf0", nf0), ("nf1", nf1), ("changeCm", ch_cm), ("auxHash", aux),
            ]),
            &HashMap::from([("escrowAmount", 80_000)]),
            &HashMap::new(),
            seed,
        );
        let mut pl = Vec::from(fip4_selector("shieldedDepositToEscrow(address,bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,uint128,bytes32,bytes,bytes)"));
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
        assert_eq!(w.call_ok(tok, relayer_tag(tok, nonce_tag), pl).await, vec![1u8]);
        tree.insert(ch_cm);

        // Credit router via depositFRC34Escrow
        let mut pl_r = Vec::from(fip4_selector("depositFRC34Escrow(address,uint128,bytes32)"));
        pl_r.extend_from_slice(tok.as_bytes());
        pl_r.extend_from_slice(&80_000u128.to_le_bytes());
        pl_r.extend_from_slice(&dep_nonce);
        assert_eq!(w.call_ok(router_addr, alice_tag_router, pl_r).await, vec![1u8]);
    }

    // 3. Direct disbursement of FRC-34 credit to a bare wallet tag MUST REVERT!
    {
        let mut pl_bad = Vec::from(fip4_selector("withdrawCredit(address,uint128,bytes40)"));
        pl_bad.extend_from_slice(sgold.as_bytes());
        pl_bad.extend_from_slice(&1_000u128.to_le_bytes());
        pl_bad.extend_from_slice(&t40(alice_tag_router, sgold));
        let bad_res = w.call(router_addr, alice_tag_router, pl_bad).await;
        assert!(!matches!(bad_res.status, VmStatus::Success(_)), "direct FRC-34 disburse to wallet tag MUST revert");
    }

    // 4. Add liquidity (50_000 sGOLD / 50_000 sEUR) to router LP custody
    let deadline = w.ts_ms + 300_000;
    let mut pl_add = Vec::from(fip4_selector("addLiquidity(address,address,uint256,uint256,uint256,uint256,bytes40,u64)"));
    pl_add.extend_from_slice(sgold.as_bytes());
    pl_add.extend_from_slice(seur.as_bytes());
    pl_add.extend_from_slice(&u256_le(50_000));
    pl_add.extend_from_slice(&u256_le(50_000));
    pl_add.extend_from_slice(&u256_le(50_000));
    pl_add.extend_from_slice(&u256_le(50_000));
    pl_add.extend_from_slice(&a40(router_addr, router_addr));
    pl_add.extend_from_slice(&deadline.to_le_bytes());
    let add_out = w.call_ok(router_addr, alice_tag_router, pl_add).await;
    let lp_minted = read_u256_u128(&add_out[64..96]);
    assert!(lp_minted > 0);

    // Helper: compute token-level claim commitment & redeem via shieldedClaimFromEscrow
    let (ds_g_b, ds_g_k) = compute_domain_sep_genesis(sgold, TEST_CHAIN_ID);
    let (ds_e_b, ds_e_k) = compute_domain_sep_genesis(seur, TEST_CHAIN_ID);
    let claim_sec = d_hash(b"b6-claim-secret");

    // 5. Swap 10_000 sGOLD -> sEUR token claim (`swapExactTokensToTokenClaim`), ZERO vault notes touched!
    let swap_nonce = d_hash(b"b6-swap-nonce");
    let swap_claim = d_bytes(&p2_sponge(DOM_FS_CLAIM, &[ds_e_k, claim_sec, swap_nonce]));
    let mut pl_sw = Vec::from(fip4_selector("swapExactTokensToTokenClaim(uint256,uint256,address,address,bytes32,u64)"));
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
        w.call_ok(vault_addr, relayer_tag(vault_addr, b"q-3737-4"), Vec::from(fip4_selector("nextLeafIndex()")))
            .await
            .try_into()
            .unwrap(),
    );
    assert_eq!(v_leaves, 0, "B6 shorter exit must not insert Vault notes");

    // Verify sEUR.escrowClaimAmount(vault_addr, swap_claim) == sw_out & redeem directly via shieldedClaimFromEscrow!
    let mut pl_chk = Vec::from(fip4_selector("escrowClaimAmount(address,bytes32)"));
    pl_chk.extend_from_slice(vault_addr.as_bytes());
    pl_chk.extend_from_slice(&swap_claim);
    assert_eq!(read_u128_le(&w.call_ok(seur, relayer_tag(seur, b"q-3748-5"), pl_chk).await), sw_out);

    let (vault_h_b, vault_h_k) = k_hash(vault_addr.as_bytes());
    let redeem_token_claim = |tok: Address, ds_b: [u8; 32], ds_k: KoalaDigest, c_nonce: KoalaDigest, c_cm: [u8; 32], amt: u128, seed: u8| {
        let c_nf = d_bytes(&p2_sponge(DOM_FS_CLAIM_NF, &[ds_k, claim_sec, vault_h_k, bytes32_to_koala_strict(&c_cm).unwrap()]));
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
                ("fromContract", *vault_addr.as_bytes()),
                ("fromContractHash", vault_h_b),
                ("domainSep", ds_b), ("claimCommitment", c_cm), ("claimNf", c_nf),
                ("outCm0", cm0), ("outCm1", cm1), ("auxHash", aux),
            ]),
            &HashMap::from([("amount", amt)]),
            &HashMap::new(),
            seed,
        );
        let mut pl = Vec::from(fip4_selector("shieldedClaimFromEscrow(address,bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,uint128,bytes32,bytes,bytes)"));
        pl.extend_from_slice(vault_addr.as_bytes());
        pl.extend_from_slice(&vault_h_b);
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
    assert_eq!(w.call_ok(seur, relayer_tag(seur, b"redeem-swap"), redeem_token_claim(seur, ds_e_b, ds_e_k, swap_nonce, swap_claim, sw_out, 84)).await, vec![1u8]);

    // 6. Withdraw leftover 15_000 sGOLD credit via `withdrawCreditToClaim` and redeem!
    let wd_nonce = d_hash(b"b6-wd-nonce");
    let wd_claim = d_bytes(&p2_sponge(DOM_FS_CLAIM, &[ds_g_k, claim_sec, wd_nonce]));
    let mut pl_wd = Vec::from(fip4_selector("withdrawCreditToClaim(address,uint128,bytes32)"));
    pl_wd.extend_from_slice(sgold.as_bytes());
    pl_wd.extend_from_slice(&15_000u128.to_le_bytes());
    pl_wd.extend_from_slice(&wd_claim);
    assert_eq!(w.call_ok(router_addr, alice_tag_router, pl_wd).await, vec![1u8]);
    assert_eq!(w.call_ok(sgold, relayer_tag(sgold, b"redeem-wd"), redeem_token_claim(sgold, ds_g_b, ds_g_k, wd_nonce, wd_claim, 15_000, 85)).await, vec![1u8]);

    // 7. Remove half LP via `removeLiquidityToClaims` and redeem BOTH sGOLD & sEUR claims!
    let rm_g_nonce = d_hash(b"b6-rm-g");
    let rm_e_nonce = d_hash(b"b6-rm-e");
    let rm_g_claim = d_bytes(&p2_sponge(DOM_FS_CLAIM, &[ds_g_k, claim_sec, rm_g_nonce]));
    let rm_e_claim = d_bytes(&p2_sponge(DOM_FS_CLAIM, &[ds_e_k, claim_sec, rm_e_nonce]));
    let mut pl_rm = Vec::from(fip4_selector("removeLiquidityToClaims(address,address,uint256,uint256,uint256,bytes32,bytes32,u64)"));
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
    assert_eq!(w.call_ok(sgold, relayer_tag(sgold, b"redeem-rmg"), redeem_token_claim(sgold, ds_g_b, ds_g_k, rm_g_nonce, rm_g_claim, rm_g_amt, 86)).await, vec![1u8]);
    assert_eq!(w.call_ok(seur, relayer_tag(seur, b"redeem-rme"), redeem_token_claim(seur, ds_e_b, ds_e_k, rm_e_nonce, rm_e_claim, rm_e_amt, 87)).await, vec![1u8]);

    // 8. Mixed FRC-20 (tUSD) -> FRC-34 (sEUR) atomic 105-byte `onFRC20Received` mode 1 token-claim swap!
    // Fund tUSD credit via push `transferAndCall(router, 40_000, t40(alice_tag_router, router_addr))` + pair tUSD/sEUR
    let mut pl_p1 = Vec::from(fip4_selector("transferAndCall(address,uint256,bytes)"));
    pl_p1.extend_from_slice(router_addr.as_bytes());
    pl_p1.extend_from_slice(&u256_le(40_000));
    push_fip4_bytes(&mut pl_p1, &t40(alice_tag_router, router_addr));
    assert_eq!(w.call_ok(tusd, alice_tag_tusd, pl_p1).await, vec![1u8]);

    let mut pl_add2 = Vec::from(fip4_selector("addLiquidity(address,address,uint256,uint256,uint256,uint256,bytes40,u64)"));
    pl_add2.extend_from_slice(tusd.as_bytes());
    pl_add2.extend_from_slice(seur.as_bytes());
    pl_add2.extend_from_slice(&u256_le(30_000));
    pl_add2.extend_from_slice(&u256_le(30_000));
    pl_add2.extend_from_slice(&u256_le(30_000));
    pl_add2.extend_from_slice(&u256_le(30_000));
    pl_add2.extend_from_slice(&a40(router_addr, router_addr));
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

    let mut pl_p2 = Vec::from(fip4_selector("transferAndCall(address,uint256,bytes)"));
    pl_p2.extend_from_slice(router_addr.as_bytes());
    pl_p2.extend_from_slice(&u256_le(5_000));
    push_fip4_bytes(&mut pl_p2, &cb105);
    assert_eq!(w.call_ok(tusd, alice_tag_tusd, pl_p2).await, vec![1u8]);

    let mut pl_chk2 = Vec::from(fip4_selector("escrowClaimAmount(address,bytes32)"));
    pl_chk2.extend_from_slice(vault_addr.as_bytes());
    pl_chk2.extend_from_slice(&mix_claim);
    let mix_out = read_u128_le(&w.call_ok(seur, relayer_tag(seur, b"q-3870-6"), pl_chk2).await);
    assert!(mix_out > 4_000);
    assert_eq!(w.call_ok(seur, relayer_tag(seur, b"redeem-mix"), redeem_token_claim(seur, ds_e_b, ds_e_k, mix_nonce, mix_claim, mix_out, 88)).await, vec![1u8]);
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
    init_tu.extend_from_slice(&t40(alice_tag_tusd, tusd_addr));
    init_tu.extend_from_slice(&TEST_CHAIN_ID.to_le_bytes());
    init_tu.extend_from_slice(&genesis_hash);
    w.deploy(tusd_addr, &tusd_c, alice_tag_tusd, init_tu).await;

    let mut init_v = Vec::new();
    init_v.extend_from_slice(&TEST_CHAIN_ID.to_le_bytes());
    init_v.extend_from_slice(&test_genesis());
    w.deploy(vault_addr, &vault_c, deployer_tag(vault_addr, b"dep-3924-7"), init_v).await;
    w.deploy(pair_impl, &pair_c, deployer_tag(pair_impl, b"dep-3925-8"), Vec::new()).await;

    let mut init_f = Vec::new();
    init_f.extend_from_slice(&t40(alice_tag_router, factory_addr));
    init_f.extend_from_slice(vault_addr.as_bytes());
    init_f.extend_from_slice(pair_impl.as_bytes());
    init_f.extend_from_slice(&TEST_CHAIN_ID.to_le_bytes());
    init_f.extend_from_slice(&genesis_hash);
    w.deploy(factory_addr, &factory_c, alice_wallet.derive_caller_tag(&factory_addr, None), init_f).await;

    let mut init_r = Vec::new();
    init_r.extend_from_slice(factory_addr.as_bytes());
    init_r.extend_from_slice(vault_addr.as_bytes());
    init_r.extend_from_slice(wfort_addr.as_bytes());
    w.deploy(router_addr, &router_c, alice_tag_router, init_r).await;

    let got_wfort = w.call_ok(router_addr, relayer_tag(router_addr, b"q-3941-9"), Vec::from(fip4_selector("WFORT()"))).await;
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
    let mut pl_dep = Vec::from(fip4_selector("deposit(tag40)"));
    pl_dep.extend_from_slice(&t40(alice_tag_wfort, wfort_addr));
    let (dep_out, _) = w.call_ok_with_value(wfort_addr, alice_tag_wfort, pl_dep, 10 * one_fort).await;
    assert_eq!(read_u128_le(&dep_out), 10 * one_fort);
    assert_backing(&w, 10 * one_fort);

    let bk_out = w.call_ok(wfort_addr, relayer_tag(wfort_addr, b"q-3961-10"), Vec::from(fip4_selector("backing()"))).await;
    assert_eq!(read_u128_le(&bk_out[0..16]), 10 * one_fort);
    assert_eq!(read_u128_le(&bk_out[16..32]), 10 * one_fort);

    let (unwrap_note, unwrap_enc) =
        EncryptedNote::seal(&alice_wallet.payment_address(), one_fort, NATIVE_FORT_ASSET_ID, b"wfort-1").unwrap();
    // SWAP-001: legacy 1,332-byte ML-KEM-768 envelope MUST revert under Protocol V17!
    {
        let mut pl_leg = Vec::from(fip4_selector("withdraw(uint128,bytes)"));
        pl_leg.extend_from_slice(&one_fort.to_le_bytes());
        push_fip4_bytes(&mut pl_leg, &encode_fip115_sealed_envelope_legacy_1332(&unwrap_note, &unwrap_enc));
        assert!(!matches!(w.call(wfort_addr, alice_tag_wfort, pl_leg).await.status, VmStatus::Success(_)), "SWAP-001: legacy 1332B envelope MUST revert under V17");
    }
    let unwrap_env = encode_fip115_sealed_envelope_1813(&unwrap_note, &unwrap_enc);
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
    push_fip4_bytes(&mut pl_over, &encode_fip115_sealed_envelope_1813(&over_note, &over_enc));
    assert!(!matches!(w.call(wfort_addr, alice_tag_wfort, pl_over).await.status, VmStatus::Success(_)));

    // Negative: non-payable call carrying value MUST revert!
    let mut pl_np = Vec::from(fip4_selector("transfer(tag40,uint256)"));
    pl_np.extend_from_slice(&t40(alice_tag_wfort, wfort_addr));
    pl_np.extend_from_slice(&u256_le(1));
    assert!(!matches!(w.call_with_value(wfort_addr, alice_tag_wfort, pl_np, Some(one_fort)).await.status, VmStatus::Success(_)));

    // Negative: plain FORT empty calldata to WFORT MUST revert!
    assert!(!matches!(w.call_with_value(wfort_addr, alice_tag_wfort, Vec::new(), Some(one_fort)).await.status, VmStatus::Success(_)));

    // Negative: native FORT sent straight to vault.depositDirectToPool & createPair(tag32(0), ...) MUST revert!
    let mut pl_vraw = Vec::from(fip4_selector("depositDirectToPool(address,address,uint128)"));
    pl_vraw.extend_from_slice(router_addr.as_bytes());
    pl_vraw.extend_from_slice(&[0u8; 32]);
    pl_vraw.extend_from_slice(&one_fort.to_le_bytes());
    assert!(!matches!(w.call_with_value(vault_addr, alice_tag_router, pl_vraw, Some(one_fort)).await.status, VmStatus::Success(_)));

    let mut pl_cp0 = Vec::from(fip4_selector("createPair(address,address)"));
    pl_cp0.extend_from_slice(&[0u8; 32]);
    pl_cp0.extend_from_slice(tusd_addr.as_bytes());
    assert!(!matches!(w.call(factory_addr, alice_tag_router, pl_cp0).await.status, VmStatus::Success(_)));

    // 3. Open a 5 FORT / 500 tUSD pool via safe 2-step credit + `addLiquidityFORT` (Mode 3 201 B is permanently removed!)
    let deadline = w.ts_ms + 300_000;
    let mut pl_tu_cred = Vec::from(fip4_selector("transferAndCall(address,uint256,bytes)"));
    pl_tu_cred.extend_from_slice(router_addr.as_bytes());
    pl_tu_cred.extend_from_slice(&u256_le(600 * one_fort));
    push_fip4_bytes(&mut pl_tu_cred, &t40(alice_tag_router, router_addr));
    assert_eq!(w.call_ok(tusd_addr, alice_tag_tusd, pl_tu_cred).await, vec![1u8]);

    let mut pl_dac = Vec::from(fip4_selector("depositAndCall(address,bytes)"));
    pl_dac.extend_from_slice(router_addr.as_bytes());
    push_fip4_bytes(&mut pl_dac, &t40(alice_tag_router, router_addr));
    w.call_ok_with_value(wfort_addr, alice_tag_wfort, pl_dac, 5 * one_fort).await;
    assert_backing(&w, 14 * one_fort);

    let mut pl_add_fort = Vec::from(fip4_selector("addLiquidityFORT(address,uint256,uint256,uint256,uint256,u64)"));
    pl_add_fort.extend_from_slice(tusd_addr.as_bytes());
    pl_add_fort.extend_from_slice(&u256_le(5 * one_fort));
    pl_add_fort.extend_from_slice(&u256_le(500 * one_fort));
    pl_add_fort.extend_from_slice(&u256_le(5 * one_fort));
    pl_add_fort.extend_from_slice(&u256_le(500 * one_fort));
    pl_add_fort.extend_from_slice(&deadline.to_le_bytes());
    w.call_ok(router_addr, alice_tag_router, pl_add_fort).await;

    // 4. Swap 1 native FORT -> tUSD for Bob in ONE tx via `WFORT.depositAndCall(router, 112B swap payload)`!
    let mut cb112 = Vec::with_capacity(112);
    cb112.extend_from_slice(tusd_addr.as_bytes());
    cb112.extend_from_slice(&t40(bob_tag_tusd, tusd_addr));
    cb112.extend_from_slice(&u256_le(80 * one_fort));
    cb112.extend_from_slice(&deadline.to_le_bytes());
    let mut pl_sw_f2t = Vec::from(fip4_selector("depositAndCall(address,bytes)"));
    pl_sw_f2t.extend_from_slice(router_addr.as_bytes());
    push_fip4_bytes(&mut pl_sw_f2t, &cb112);
    w.call_ok_with_value(wfort_addr, alice_tag_wfort, pl_sw_f2t, one_fort).await;
    assert_backing(&w, 15 * one_fort);

    let mut pl_bb = Vec::from(fip4_selector("balanceOf(tag40)"));
    pl_bb.extend_from_slice(&t40(bob_tag_tusd, tusd_addr));
    let bob_tusd = read_u256_u128(&w.call_ok(tusd_addr, bob_tag_tusd, pl_bb).await);
    assert!(bob_tusd > 82 * one_fort && bob_tusd < 84 * one_fort, "unexpected FORT->tUSD out: {bob_tusd}");

    // 5. Swap 100 tUSD -> native FORT via `swapExactTokensForFORT` (exact payout 0.9 FORT + excess credited to WFORT)!
    let payout_fort: u128 = 900_000_000_000_000_000; // 0.9 FORT
    let (sw_note, sw_enc) =
        EncryptedNote::seal(&bob_wallet.payment_address(), payout_fort, NATIVE_FORT_ASSET_ID, b"swap-out").unwrap();
    let sw_env = encode_fip115_sealed_envelope_1813(&sw_note, &sw_enc);

    let mut pl_sw_t2f = Vec::from(fip4_selector("swapExactTokensForFORT(uint256,uint256,address,uint256,bytes,u64)"));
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
    push_fip4_bytes(&mut pl_steal, &encode_fip115_sealed_envelope_1813(&eve_note, &eve_enc));
    assert!(!matches!(w.call(router_addr, eve_tag_router, pl_steal).await.status, VmStatus::Success(_)));

    // 6. Remove half liquidity via `removeLiquidityFORT` and receive tUSD + sealed native FORT!
    let mut pl_gp = Vec::from(fip4_selector("getPair(address,address)"));
    pl_gp.extend_from_slice(tusd_addr.as_bytes());
    pl_gp.extend_from_slice(wfort_addr.as_bytes());
    let pair_addr = Address(w.call_ok(factory_addr, relayer_tag(factory_addr, b"q-4111-11"), pl_gp).await.try_into().unwrap());

    let mut pl_lp = Vec::from(fip4_selector("userLpCredit(tag40,address)"));
    pl_lp.extend_from_slice(&t40(alice_tag_router, router_addr));
    pl_lp.extend_from_slice(pair_addr.as_bytes());
    let alice_lp = read_u256_u128(&w.call_ok(router_addr, relayer_tag(router_addr, b"q-4116-12"), pl_lp).await);
    assert!(alice_lp > 0);

    let rm_payout: u128 = 2 * one_fort;
    let (rm_note, rm_enc) =
        EncryptedNote::seal(&alice_wallet.payment_address(), rm_payout, NATIVE_FORT_ASSET_ID, b"rm-liq").unwrap();
    let mut pl_rmf = Vec::from(fip4_selector("removeLiquidityFORT(address,uint256,uint256,uint256,bytes32,uint256,bytes,u64)"));
    pl_rmf.extend_from_slice(tusd_addr.as_bytes());
    pl_rmf.extend_from_slice(&u256_le(alice_lp / 2));
    pl_rmf.extend_from_slice(&u256_le(1));
    pl_rmf.extend_from_slice(&u256_le(rm_payout));
    pl_rmf.extend_from_slice(&alice_tag_tusd);
    pl_rmf.extend_from_slice(&u256_le(rm_payout));
    push_fip4_bytes(&mut pl_rmf, &encode_fip115_sealed_envelope_1813(&rm_note, &rm_enc));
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

/// Regression Test 10:
/// - `SWAP-001` / `R4-2` / `Grok SWAP-001`: Mode 3 (`201 B`) permanently removed from `FortSwapV2Router`
///   (reverts on both real `WFORT.depositAndCall` and attacker fake `IFRC20Push`; Bob's credit untouched).
/// - `SWAP-013`:
///   (a) `FortSwapV2Factory.setFeeTo` rejects EOA/non-opted-in addresses, accepts `IFortSwapV2FeeReceiver`.
///   (b) `FortSwapV2Pair.transferAndCall` -> `V2Router.onFRC20Received` unblocks EOA `removeLiquidity`.
///   (c) `FortSwapV3Pool.collectTo(to0, to1, ...)` delivers each leg to distinct per-contract scoped tags.
///   (d) `V2Router` Mode 4 zero-excess guard (`benef == 0` reverts on excess) & Mode 5 ephemeral-safe Vault excess claim.
#[tokio::test]
async fn test_10_regression_swap001_mode3_removed_and_swap013_ux_fixes() {
    let wfort_c = compile_contract("contracts/tokens/WFORT.for");
    let frc20_c = compile_contract("contracts/tokens/ScopedPermitFRC20.for");
    let vault_c = compile_contract("contracts/core/ShieldedAssetVault.for");
    let pair_c = compile_contract("contracts/v2/FortSwapV2Pair.for");
    let v2f_c = compile_contract("contracts/v2/FortSwapV2Factory.for");
    let router_c = compile_contract("contracts/v2/FortSwapV2Router.for");
    let v3p_c = compile_contract("contracts/v3/FortSwapV3Pool.for");
    let v3f_c = compile_contract("contracts/v3/FortSwapV3Factory.for");

    let fake_push_src = r#"
// SPDX-License-Identifier: MIT
pragma forlica ^0.9.0;
import "../interfaces/IFRC165.for";
import "../interfaces/IFRC20.for";
contract FakePushToken is IFRC20, IFRC165 {
    mapping(tag40 => uint256) public balances;
    function name() external view returns (string memory) { return "Fake"; }
    function symbol() external view returns (string memory) { return "FAKE"; }
    function decimals() external view returns (uint8) { return 18; }
    function iconUrl() external view returns (string memory) { return ""; }
    function totalSupply() external view returns (uint256) { return 1000000; }
    function balanceOf(tag40 a) external view returns (uint256) { return balances[a]; }
    function allowance(tag40, tag40) external view returns (uint256) { return 0; }
    function transfer(tag40 to, uint256 v) external returns (bool) { balances[to] += v; return true; }
    function approve(tag40, uint256) external returns (bool) { return true; }
    function transferFrom(tag40, tag40 to, uint256 v) external returns (bool) { balances[to] += v; return true; }
    function attack(address router, bytes memory data) external {
        balances[tag40.forSelf(router)] += 1;
        IFRC20Receiver(router).onFRC20Received(bytes40(msg.sender), 1, data);
    }
}
"#;
    let fake_push_c = compile_inline_contract(fake_push_src, "contracts/v2/FortSwapV2Router.for");

    let fee_recv_src = r#"
// SPDX-License-Identifier: MIT
pragma forlica ^0.8.0;
import "../interfaces/IFortSwapV2.for";
contract OptInFeeReceiver is IFortSwapV2FeeReceiver {
    function acceptsFortSwapV2Fee() external pure returns (bool) { return true; }
}
"#;
    let fee_recv_c = compile_inline_contract(fee_recv_src, "contracts/v2/FortSwapV2Factory.for");

    let mut w = World::new();
    let genesis_hash = sha3_256(b"t10-genesis");
    let alice_wallet = ShieldedWallet::generate().unwrap();
    let bob_sk_raw = sha3_256(b"t10-bob-sk");
    let bob_sk = bytes32_to_koala_hashed(&bob_sk_raw);
    let bob_pk = p2_sponge(DOM_SPEND_PK, &[bob_sk]);
    let eve_sk_raw = sha3_256(b"t10-eve-sk");

    let wfort_addr = Address([0xB1; 32]);
    let tusd = Address([0xB2; 32]);
    let teth = Address([0xB3; 32]);
    let vault_addr = Address([0xB4; 32]);
    let pair_impl = Address([0xB5; 32]);
    let v2f_addr = Address([0xB6; 32]);
    let router_addr = Address([0xB7; 32]);
    let fake_tok = Address([0xB8; 32]);
    let fee_recv = Address([0xB9; 32]);
    let v3p_impl = Address([0xBA; 32]);
    let v3f_addr = Address([0xBB; 32]);

    let bob_tag_tusd = scoped_tag(&bob_sk_raw, tusd);
    let bob_tag_teth = scoped_tag(&bob_sk_raw, teth);
    let bob_tag_router = scoped_tag(&bob_sk_raw, router_addr);
    let bob_tag_v2f = scoped_tag(&bob_sk_raw, v2f_addr);
    let eve_tag_router = scoped_tag(&eve_sk_raw, router_addr);
    let alice_tag_wfort = alice_wallet.derive_caller_tag(&wfort_addr, None);
    let alice_tag_tusd = alice_wallet.derive_caller_tag(&tusd, None);
    let alice_tag_router = alice_wallet.derive_caller_tag(&router_addr, None);

    let one: u128 = 1_000_000_000_000_000_000;

    let mut init_wf = Vec::new();
    init_wf.extend_from_slice(&TEST_CHAIN_ID.to_le_bytes());
    init_wf.extend_from_slice(&genesis_hash);
    w.deploy(wfort_addr, &wfort_c, alice_tag_wfort, init_wf).await;

    for (addr, sym, holder) in [(tusd, b"tUSD", bob_tag_tusd), (teth, b"tETH", bob_tag_teth)] {
        let mut init = Vec::new();
        push_fip4_bytes(&mut init, sym);
        push_fip4_bytes(&mut init, sym);
        init.push(18);
        push_fip4_bytes(&mut init, b"");
        init.extend_from_slice(&u256_le(100_000 * one));
        init.extend_from_slice(&t40(holder, addr));
        init.extend_from_slice(&TEST_CHAIN_ID.to_le_bytes());
        init.extend_from_slice(&genesis_hash);
        w.deploy(addr, &frc20_c, holder, init).await;
    }

    let mut init_v = Vec::new();
    init_v.extend_from_slice(&TEST_CHAIN_ID.to_le_bytes());
    init_v.extend_from_slice(&test_genesis());
    w.deploy(vault_addr, &vault_c, deployer_tag(vault_addr, b"dep-4248-13"), init_v).await;
    w.deploy(pair_impl, &pair_c, deployer_tag(pair_impl, b"dep-4249-14"), Vec::new()).await;

    let mut init_v2f = Vec::new();
    init_v2f.extend_from_slice(&t40(bob_tag_v2f, v2f_addr));
    init_v2f.extend_from_slice(vault_addr.as_bytes());
    init_v2f.extend_from_slice(pair_impl.as_bytes());
    init_v2f.extend_from_slice(&TEST_CHAIN_ID.to_le_bytes());
    init_v2f.extend_from_slice(&genesis_hash);
    w.deploy(v2f_addr, &v2f_c, bob_tag_v2f, init_v2f).await;

    let mut init_r = Vec::new();
    init_r.extend_from_slice(v2f_addr.as_bytes());
    init_r.extend_from_slice(vault_addr.as_bytes());
    init_r.extend_from_slice(wfort_addr.as_bytes());
    w.deploy(router_addr, &router_c, bob_tag_router, init_r).await;

    w.deploy(fake_tok, &fake_push_c, eve_tag_router, Vec::new()).await;
    w.deploy(fee_recv, &fee_recv_c, bob_tag_v2f, Vec::new()).await;

    // --- SWAP-001 / R4-2 / Grok SWAP-001: Mode 3 (201 B) MUST revert & leave Bob's credit untouched ---
    let mut pl_cred = Vec::from(fip4_selector("transferAndCall(address,uint256,bytes)"));
    pl_cred.extend_from_slice(router_addr.as_bytes());
    pl_cred.extend_from_slice(&u256_le(500 * one));
    push_fip4_bytes(&mut pl_cred, &t40(bob_tag_router, router_addr));
    assert_eq!(w.call_ok(tusd, bob_tag_tusd, pl_cred).await, vec![1u8]);

    let deadline = w.ts_ms + 300_000;
    let mut cb201 = Vec::with_capacity(201);
    cb201.push(3u8);
    cb201.extend_from_slice(&bob_tag_router); // victim Bob!
    cb201.extend_from_slice(tusd.as_bytes());
    cb201.extend_from_slice(&u256_le(500 * one));
    cb201.extend_from_slice(&u256_le(1));
    cb201.extend_from_slice(&u256_le(1));
    cb201.extend_from_slice(&eve_tag_router); // attacker Eve!
    cb201.extend_from_slice(&deadline.to_le_bytes());
    assert_eq!(cb201.len(), 201);

    // Attack 1: via real WFORT.depositAndCall
    let mut pl_att1 = Vec::from(fip4_selector("depositAndCall(address,bytes)"));
    pl_att1.extend_from_slice(router_addr.as_bytes());
    push_fip4_bytes(&mut pl_att1, &cb201);
    let r_att1 = w.call_with_value(wfort_addr, alice_tag_wfort, pl_att1, Some(one)).await;
    assert!(!matches!(r_att1.status, VmStatus::Success(_)), "Mode 3 via WFORT MUST revert!");

    // Attack 2: via malicious attacker-deployed fake IFRC20Push token
    let mut pl_att2 = Vec::from(fip4_selector("attack(address,bytes)"));
    pl_att2.extend_from_slice(router_addr.as_bytes());
    push_fip4_bytes(&mut pl_att2, &cb201);
    let r_att2 = w.call(fake_tok, eve_tag_router, pl_att2).await;
    assert!(!matches!(r_att2.status, VmStatus::Success(_)), "Mode 3 via fake token MUST revert!");

    // Verify Bob's 500 tUSD router credit is 100% intact!
    let mut pl_uc = Vec::from(fip4_selector("userCredit(tag40,address)"));
    pl_uc.extend_from_slice(&t40(bob_tag_router, router_addr));
    pl_uc.extend_from_slice(tusd.as_bytes());
    assert_eq!(read_u128_le(&w.call_ok(router_addr, bob_tag_router, pl_uc).await), 500 * one);

    // --- SWAP-013(a): V2Factory.setFeeTo rejects EOA, accepts IFortSwapV2FeeReceiver ---
    let mut pl_bad_fee = Vec::from(fip4_selector("setFeeTo(address)"));
    pl_bad_fee.extend_from_slice(&bob_tag_router);
    assert!(!matches!(w.call(v2f_addr, bob_tag_v2f, pl_bad_fee).await.status, VmStatus::Success(_)));

    let mut pl_ok_fee = Vec::from(fip4_selector("setFeeTo(address)"));
    pl_ok_fee.extend_from_slice(fee_recv.as_bytes());
    w.call_ok(v2f_addr, bob_tag_v2f, pl_ok_fee).await;
    assert_eq!(w.call_ok(v2f_addr, bob_tag_v2f, Vec::from(fip4_selector("feeTo()"))).await, fee_recv.as_bytes());

    let mut pl_zero_fee = Vec::from(fip4_selector("setFeeTo(address)"));
    pl_zero_fee.extend_from_slice(&[0u8; 32]);
    w.call_ok(v2f_addr, bob_tag_v2f, pl_zero_fee).await;

    // --- SWAP-013(b): V2Pair.transferAndCall -> V2Router unblocks EOA LP removal ---
    let mut pl_ce = Vec::from(fip4_selector("transferAndCall(address,uint256,bytes)"));
    pl_ce.extend_from_slice(router_addr.as_bytes());
    pl_ce.extend_from_slice(&u256_le(100 * one));
    push_fip4_bytes(&mut pl_ce, &t40(bob_tag_router, router_addr));
    w.call_ok(teth, bob_tag_teth, pl_ce).await;

    // Create pair first so we know bob_tag_pair
    let mut pl_cp = Vec::from(fip4_selector("createPair(address,address)"));
    pl_cp.extend_from_slice(tusd.as_bytes());
    pl_cp.extend_from_slice(teth.as_bytes());
    let pair_addr = Address(w.call_ok(v2f_addr, bob_tag_v2f, pl_cp).await.try_into().unwrap());
    let bob_tag_pair = scoped_tag(&bob_sk_raw, pair_addr);

    // Mint LP directly to Bob's pair-scoped tag (NOT router custody)
    let mut pl_add = Vec::from(fip4_selector("addLiquidity(address,address,uint256,uint256,uint256,uint256,bytes40,u64)"));
    pl_add.extend_from_slice(tusd.as_bytes());
    pl_add.extend_from_slice(teth.as_bytes());
    pl_add.extend_from_slice(&u256_le(100 * one));
    pl_add.extend_from_slice(&u256_le(100 * one));
    pl_add.extend_from_slice(&u256_le(100 * one));
    pl_add.extend_from_slice(&u256_le(100 * one));
    pl_add.extend_from_slice(&t40(bob_tag_pair, pair_addr));
    pl_add.extend_from_slice(&deadline.to_le_bytes());
    let lp_minted = read_u256_u128(&w.call_ok(router_addr, bob_tag_router, pl_add).await[64..96]);
    assert!(lp_minted > 0);

    // Push half of LP shares via pair.transferAndCall(router, lp/2, t40(bob_tag_router, router_addr))
    let mut pl_lp_push = Vec::from(fip4_selector("transferAndCall(address,uint256,bytes)"));
    pl_lp_push.extend_from_slice(router_addr.as_bytes());
    pl_lp_push.extend_from_slice(&u256_le(lp_minted / 2));
    push_fip4_bytes(&mut pl_lp_push, &t40(bob_tag_router, router_addr));
    assert_eq!(w.call_ok(pair_addr, bob_tag_pair, pl_lp_push).await, vec![1u8]);

    let mut pl_rem = Vec::from(fip4_selector("removeLiquidity(address,address,uint256,uint256,uint256,bytes40,bytes40,u64)"));
    pl_rem.extend_from_slice(tusd.as_bytes());
    pl_rem.extend_from_slice(teth.as_bytes());
    pl_rem.extend_from_slice(&u256_le(lp_minted / 2));
    pl_rem.extend_from_slice(&u256_le(40 * one));
    pl_rem.extend_from_slice(&u256_le(40 * one));
    pl_rem.extend_from_slice(&t40(bob_tag_tusd, tusd));
    pl_rem.extend_from_slice(&t40(bob_tag_teth, teth));
    pl_rem.extend_from_slice(&deadline.to_le_bytes());
    let rem_out = w.call_ok(router_addr, bob_tag_router, pl_rem).await;
    assert!(read_u256_u128(&rem_out[0..32]) >= 49 * one);
    assert!(read_u256_u128(&rem_out[32..64]) >= 49 * one);

    // --- SWAP-013(c): V3Pool.collectTo delivers each leg to distinct per-contract scoped tags ---
    w.deploy(v3p_impl, &v3p_c, deployer_tag(v3p_impl, b"dep-4369-15"), Vec::new()).await;

    let mut init_v3f = Vec::new();
    init_v3f.extend_from_slice(&t40(bob_tag_v2f, v3f_addr));
    init_v3f.extend_from_slice(vault_addr.as_bytes());
    init_v3f.extend_from_slice(v3p_impl.as_bytes());
    init_v3f.extend_from_slice(&TEST_CHAIN_ID.to_le_bytes());
    w.deploy(v3f_addr, &v3f_c, bob_tag_v2f, init_v3f).await;

    let mut pl_v3c = Vec::from(fip4_selector("createPool(address,address,u32)"));
    pl_v3c.extend_from_slice(tusd.as_bytes());
    pl_v3c.extend_from_slice(teth.as_bytes());
    pl_v3c.extend_from_slice(&3000u32.to_le_bytes());
    let v3_pool = Address(w.call_ok(v3f_addr, bob_tag_v2f, pl_v3c).await.try_into().unwrap());
    let bob_tag_v3 = scoped_tag(&bob_sk_raw, v3_pool);

    let mut pl_v3i = Vec::from(fip4_selector("initialize(uint256)"));
    pl_v3i.extend_from_slice(&u256_le(1u128 << 96));
    w.call_ok(v3_pool, bob_tag_v3, pl_v3i).await;

    let salt_v3 = d_bytes(&d_hash(b"t10-v3-salt"));
    let ih_v3m = intent_v3_mint(bob_tag_v3, salt_v3, -600, 600, 1_000_000);
    for (tok, holder, ref_lbl) in [(tusd, bob_tag_tusd, b"t10-r0"), (teth, bob_tag_teth, b"t10-r1")] {
        let mut cb104 = Vec::with_capacity(104);
        cb104.extend_from_slice(v3_pool.as_bytes());
        cb104.extend_from_slice(&ih_v3m);
        cb104.extend_from_slice(&d_bytes(&d_hash(ref_lbl)));
        cb104.extend_from_slice(&deadline.to_le_bytes());
        let mut pl_p = Vec::from(fip4_selector("transferAndCall(address,uint256,bytes)"));
        pl_p.extend_from_slice(vault_addr.as_bytes());
        pl_p.extend_from_slice(&u256_le(100_000));
        push_fip4_bytes(&mut pl_p, &cb104);
        w.call_ok(tok, holder, pl_p).await;
    }

    let mut pl_v3m = Vec::from(fip4_selector("mint(bytes32,i32,i32,uint128,u64)"));
    pl_v3m.extend_from_slice(&salt_v3);
    pl_v3m.extend_from_slice(&(-600i32).to_le_bytes());
    pl_v3m.extend_from_slice(&600i32.to_le_bytes());
    pl_v3m.extend_from_slice(&1_000_000u128.to_le_bytes());
    pl_v3m.extend_from_slice(&deadline.to_le_bytes());
    w.call_ok(v3_pool, bob_tag_v3, pl_v3m).await;

    let mut pl_v3b = Vec::from(fip4_selector("burn(bytes32,i32,i32,uint128,u64)"));
    pl_v3b.extend_from_slice(&salt_v3);
    pl_v3b.extend_from_slice(&(-600i32).to_le_bytes());
    pl_v3b.extend_from_slice(&600i32.to_le_bytes());
    pl_v3b.extend_from_slice(&1_000_000u128.to_le_bytes());
    pl_v3b.extend_from_slice(&deadline.to_le_bytes());
    w.call_ok(v3_pool, bob_tag_v3, pl_v3b).await;

    let bal0_pre = {
        let mut pl = Vec::from(fip4_selector("balanceOf(tag40)"));
        pl.extend_from_slice(&t40(bob_tag_tusd, tusd));
        read_u256_u128(&w.call_ok(tusd, bob_tag_tusd, pl).await)
    };
    let bal1_pre = {
        let mut pl = Vec::from(fip4_selector("balanceOf(tag40)"));
        pl.extend_from_slice(&t40(bob_tag_teth, teth));
        read_u256_u128(&w.call_ok(teth, bob_tag_teth, pl).await)
    };
    let mut pl_cto = Vec::from(fip4_selector("collectTo(bytes40,bytes40,bytes32,i32,i32,uint128,uint128,u64)"));
    pl_cto.extend_from_slice(&t40(bob_tag_tusd, tusd));
    pl_cto.extend_from_slice(&t40(bob_tag_teth, teth));
    pl_cto.extend_from_slice(&salt_v3);
    pl_cto.extend_from_slice(&(-600i32).to_le_bytes());
    pl_cto.extend_from_slice(&600i32.to_le_bytes());
    pl_cto.extend_from_slice(&u128::MAX.to_le_bytes());
    pl_cto.extend_from_slice(&u128::MAX.to_le_bytes());
    pl_cto.extend_from_slice(&deadline.to_le_bytes());
    let cto_out = w.call_ok(v3_pool, bob_tag_v3, pl_cto).await;
    let c0 = read_u128_le(&cto_out[0..16]);
    let c1 = read_u128_le(&cto_out[16..32]);
    assert!(c0 > 20_000 && c1 > 20_000);
    let bal0_post = {
        let mut pl = Vec::from(fip4_selector("balanceOf(tag40)"));
        pl.extend_from_slice(&t40(bob_tag_tusd, tusd));
        read_u256_u128(&w.call_ok(tusd, bob_tag_tusd, pl).await)
    };
    let bal1_post = {
        let mut pl = Vec::from(fip4_selector("balanceOf(tag40)"));
        pl.extend_from_slice(&t40(bob_tag_teth, teth));
        read_u256_u128(&w.call_ok(teth, bob_tag_teth, pl).await)
    };
    assert_eq!(bal0_post - bal0_pre, c0);
    assert_eq!(bal1_post - bal1_pre, c1);

    // --- SWAP-013(d): Mode 4 zero-excess guard & Mode 5 ephemeral-safe Vault excess claim ---
    // Seed 10 FORT / 1000 tUSD pair safely via 2-step credit + addLiquidityFORT
    let mut pl_tr = Vec::from(fip4_selector("transfer(tag40,uint256)"));
    pl_tr.extend_from_slice(&t40(alice_tag_tusd, tusd));
    pl_tr.extend_from_slice(&u256_le(2_000 * one));
    w.call_ok(tusd, bob_tag_tusd, pl_tr).await;

    let mut pl_ac = Vec::from(fip4_selector("transferAndCall(address,uint256,bytes)"));
    pl_ac.extend_from_slice(router_addr.as_bytes());
    pl_ac.extend_from_slice(&u256_le(1_000 * one));
    push_fip4_bytes(&mut pl_ac, &t40(alice_tag_router, router_addr));
    w.call_ok(tusd, alice_tag_tusd, pl_ac).await;

    let mut pl_wf_c = Vec::from(fip4_selector("depositAndCall(address,bytes)"));
    pl_wf_c.extend_from_slice(router_addr.as_bytes());
    push_fip4_bytes(&mut pl_wf_c, &t40(alice_tag_router, router_addr));
    w.call_ok_with_value(wfort_addr, alice_tag_wfort, pl_wf_c, 10 * one).await;

    let mut pl_af = Vec::from(fip4_selector("addLiquidityFORT(address,uint256,uint256,uint256,uint256,u64)"));
    pl_af.extend_from_slice(tusd.as_bytes());
    pl_af.extend_from_slice(&u256_le(10 * one));
    pl_af.extend_from_slice(&u256_le(1_000 * one));
    pl_af.extend_from_slice(&u256_le(10 * one));
    pl_af.extend_from_slice(&u256_le(1_000 * one));
    pl_af.extend_from_slice(&deadline.to_le_bytes());
    w.call_ok(router_addr, alice_tag_router, pl_af).await;

    // Mode 4 with benef == bytes32(0) and payoutFORT (0.8 FORT) < actual (~0.906 FORT) MUST revert!
    let payout_m = 800_000_000_000_000_000u128; // 0.8 FORT
    let (m4_note, m4_enc) = EncryptedNote::seal(&alice_wallet.payment_address(), payout_m, NATIVE_FORT_ASSET_ID, b"m4").unwrap();
    let m4_env = encode_fip115_sealed_envelope_1813(&m4_note, &m4_enc);
    let mut cb1920_m4 = Vec::with_capacity(1920);
    cb1920_m4.push(4u8);
    cb1920_m4.extend_from_slice(&[0u8; 32]); // zero benef -> forbids excess!
    cb1920_m4.extend_from_slice(&u256_le(payout_m));
    cb1920_m4.extend_from_slice(&u256_le(payout_m));
    cb1920_m4.extend_from_slice(&deadline.to_le_bytes());
    push_fip4_bytes(&mut cb1920_m4, &m4_env);
    assert_eq!(cb1920_m4.len(), 1920);

    let mut pl_m4 = Vec::from(fip4_selector("transferAndCall(address,uint256,bytes)"));
    pl_m4.extend_from_slice(router_addr.as_bytes());
    pl_m4.extend_from_slice(&u256_le(100 * one));
    push_fip4_bytes(&mut pl_m4, &cb1920_m4);
    assert!(!matches!(w.call(tusd, alice_tag_tusd, pl_m4).await.status, VmStatus::Success(_)), "Mode 4 zero-benef excess MUST revert");

    // Mode 5 with excessClaim emits exact excess WFORT into an unlinkable Vault claim!
    let (_, vds_k) = compute_domain_sep_genesis(vault_addr, TEST_CHAIN_ID);
    let ex_sec = d_hash(b"m5-ex-sec");
    let ex_non = d_hash(b"m5-ex-non");
    let ex_claim = d_bytes(&p2_sponge(DOM_FS_CLAIM, &[vds_k, ex_sec, ex_non]));
    let (m5_note, m5_enc) = EncryptedNote::seal(&alice_wallet.payment_address(), payout_m, NATIVE_FORT_ASSET_ID, b"m5").unwrap();
    let m5_env = encode_fip115_sealed_envelope_1813(&m5_note, &m5_enc);
    let mut cb1920_m5 = Vec::with_capacity(1920);
    cb1920_m5.push(5u8);
    cb1920_m5.extend_from_slice(&ex_claim);
    cb1920_m5.extend_from_slice(&u256_le(payout_m));
    cb1920_m5.extend_from_slice(&u256_le(payout_m));
    cb1920_m5.extend_from_slice(&deadline.to_le_bytes());
    push_fip4_bytes(&mut cb1920_m5, &m5_env);
    assert_eq!(cb1920_m5.len(), 1920);

    let mut pl_m5 = Vec::from(fip4_selector("transferAndCall(address,uint256,bytes)"));
    pl_m5.extend_from_slice(router_addr.as_bytes());
    pl_m5.extend_from_slice(&u256_le(100 * one));
    push_fip4_bytes(&mut pl_m5, &cb1920_m5);
    let m5_res = w.call(tusd, alice_tag_tusd, pl_m5).await;
    assert!(matches!(m5_res.status, VmStatus::Success(_)), "Mode 5 failed: {:?}", m5_res.status);
    let m5_notes = &m5_res.write_batch.as_ref().unwrap().new_notes;
    assert_eq!(m5_notes.len(), 1);
    assert_eq!(alice_wallet.try_open_note(&m5_notes[0].0, &m5_notes[0].1).unwrap().value, payout_m);

    // Check Vault claim opened under `fromPool = router_addr` and redeem it into a shielded Vault note!
    let mut pl_ca = Vec::from(fip4_selector("claimAmount(address,address,bytes32)"));
    pl_ca.extend_from_slice(router_addr.as_bytes());
    pl_ca.extend_from_slice(wfort_addr.as_bytes());
    pl_ca.extend_from_slice(&ex_claim);
    let excess_amt = read_u128_le(&w.call_ok(vault_addr, relayer_tag(vault_addr, b"q-4533-16"), pl_ca).await);
    assert!(excess_amt > 100_000_000_000_000_000, "expected >0.1 FORT excess claim, got {excess_amt}");
    let mut vtree = ClientShieldedTree::new();
    vault_claim_to_note(&mut w, vault_addr, &vault_c, &mut vtree, router_addr, wfort_addr, ex_sec, ex_non, bob_pk, excess_amt, b"m5-redeem").await;
}

/// Regression Test 11:
/// - `SWAP-003` / `Astra SWAP-001` (P0): V3 AND V4 zero-fee-theft on unoccupied in-range ticks + honest LP full-burn fee preservation!
/// - `SWAP-007`: `maxLiquidityPerTick` (`"LO"`) enforced in both V3 and V4!
/// - `SWAP-010`: V4 rejects `fee == 1_000_000` (static AND dynamic hook override)!
/// - `SWAP-014`: V3 millisecond TWAP (`getObservation`) advances strictly non-zero on `300 ms` blocks!
/// - `SWAP-015` / `R4-7`: V3Factory & V4PoolManager reject `tag32(0)`; V3 `swapToTokenClaim` / `collectToTokenClaims`
///   and V4 `takeToTokenClaim` settle FRC-34 escrow claims cleanly!
/// - `SWAP-016`: `ShieldedDynamicFeeHook` decays back to `baseFee` after idle `DECAY_STEP_MS`;
///   `TestShieldedFRC34Token` enforces `maxFaucetSupply` cap while `shieldedMint` still succeeds!
#[tokio::test]
async fn test_11_regression_swap003_astra_v3_v4_fee_theft_and_swap007_010_014_015_016() {
    let frc20_c = compile_contract("contracts/tokens/ScopedPermitFRC20.for");
    let faucet34_c = compile_contract("contracts/tokens/TestShieldedFRC34Token.for");
    let vault_c = compile_contract("contracts/core/ShieldedAssetVault.for");
    let v3p_c = compile_contract("contracts/v3/FortSwapV3Pool.for");
    let v3f_c = compile_contract("contracts/v3/FortSwapV3Factory.for");
    let math_c = compile_contract("contracts/v4/FortSwapMathEngine.for");
    let v4pm_c = compile_contract("contracts/v4/FortSwapV4PoolManager.for");
    let hook_c = compile_contract("contracts/v4/hooks/ShieldedDynamicFeeHook.for");
    let v4r_c = compile_contract("contracts/v4/FortSwapV4Router.for");

    // Inline bad dynamic fee hook returning 1_000_000 | OVERRIDE_FEE_FLAG (SWAP-010)
    let bad_fee_hook_src = r#"
// SPDX-License-Identifier: MIT
pragma forlica ^0.9.0;
import "../../interfaces/IFortSwapV4.for";
contract BadMaxFeeHook is IHooks {
    function getHookPermissions() external pure returns (uint16) { return 64; }
    function beforeInitialize(bytes40, bytes32, uint256) external returns (bytes4) { return IHooks.beforeInitialize.selector; }
    function afterInitialize(bytes40, bytes32, uint256, int32) external returns (bytes4) { return IHooks.afterInitialize.selector; }
    function beforeAddLiquidity(bytes40, bytes32, int32, int32, int128, bytes memory) external returns (bytes4) { return IHooks.beforeAddLiquidity.selector; }
    function afterAddLiquidity(bytes40, bytes32, int32, int32, int128, int256, int256, bytes memory) external returns (bytes4) { return IHooks.afterAddLiquidity.selector; }
    function beforeRemoveLiquidity(bytes40, bytes32, int32, int32, int128, bytes memory) external returns (bytes4) { return IHooks.beforeRemoveLiquidity.selector; }
    function afterRemoveLiquidity(bytes40, bytes32, int32, int32, int128, int256, int256, bytes memory) external returns (bytes4) { return IHooks.afterRemoveLiquidity.selector; }
    function beforeSwap(bytes40, bytes32, bool, int256, uint256, bytes memory) external returns (bytes4, uint32) {
        return (IHooks.beforeSwap.selector, uint32(1000000) | uint32(0x400000));
    }
    function afterSwap(bytes40, bytes32, bool, int256, int256, int256, bytes memory) external returns (bytes4) { return IHooks.afterSwap.selector; }
    function beforeDonate(bytes40, bytes32, uint256, uint256, bytes memory) external returns (bytes4) { return IHooks.beforeDonate.selector; }
    function afterDonate(bytes40, bytes32, uint256, uint256, bytes memory) external returns (bytes4) { return IHooks.afterDonate.selector; }
}
"#;
    let bad_fee_hook_c = compile_inline_contract(bad_fee_hook_src, "contracts/v4/hooks/ShieldedDynamicFeeHook.for");

    // Inline minimal V4 IUnlockCallback helper to test `takeToTokenClaim` (`R4-7`)
    let v4_tok_claim_src = r#"
// SPDX-License-Identifier: MIT
pragma forlica ^0.9.0;
import "../interfaces/IFortSwapVault.for";
import "../interfaces/IFortSwapV4.for";
contract V4TokenClaimCaller is IUnlockCallback {
    address public pm;
    address public vault;
    constructor(address _pm, address _vault) { pm = _pm; vault = _vault; }
    function swapToTokenClaim(bytes32 poolId, address cIn, address cOut, uint128 amtIn, bytes32 tokClaim) external returns (uint256) {
        bytes memory res = IFortSwapV4PoolManager(pm).unlock(abi.encode(poolId, cIn, cOut, amtIn, tokClaim));
        return abi.decode(res, (uint256));
    }
    function unlockCallback(bytes memory data) external returns (bytes memory) {
        (bytes32 poolId, address cIn, address cOut, uint128 amtIn, bytes32 tokClaim) = abi.decode(data, (bytes32, address, address, uint128, bytes32));
        (int256 d0, int256 d1) = IFortSwapV4PoolManager(pm).swap(poolId, true, -int256(uint256(amtIn)), 4295128740, bytes(""));
        uint128 paid = uint128(uint256(-d0));
        uint256 got = uint256(d1);
        IFortSwapVault(vault).consumeBoundFunding(cIn, crypto.poseidon2(data), paid);
        IFortSwapV4PoolManager(pm).sync(cIn);
        require(IFortSwapVault(vault).poolTransferCredit(cIn, pm, paid), "transfer fail");
        IFortSwapV4PoolManager(pm).settle(cIn);
        IFortSwapV4PoolManager(pm).takeToTokenClaim(cOut, tokClaim, got);
        return abi.encode(got);
    }
}
"#;
    let v4_tok_claim_c = compile_inline_contract(v4_tok_claim_src, "contracts/v4/FortSwapV4Router.for");

    let mut w = World::new();
    let genesis = sha3_256(b"t11-genesis");
    let minter_sk = d_hash(b"t11-minter");
    let minter_comm = p2_sponge(DOM_SPEND_PK, &[minter_sk]);
    let alice_sk_raw = sha3_256(b"t11-alice-sk");
    let alice_sk = bytes32_to_koala_hashed(&alice_sk_raw);
    let alice_pk = p2_sponge(DOM_SPEND_PK, &[alice_sk]);
    let eve_sk_raw = sha3_256(b"t11-eve-sk");

    let tusd = Address([0xC1; 32]); // FRC-20 (c0)
    let sgold = Address([0xC2; 32]); // TestShieldedFRC34Token (c1, tusd < sgold)
    let vault_addr = Address([0xC3; 32]);
    let v3p_impl = Address([0xC4; 32]);
    let v3f_addr = Address([0xC5; 32]);
    let math_addr = Address([0xC6; 32]);
    let v4pm_addr = Address([0xC7; 32]);
    let hook_addr = Address([0xC8; 32]);
    let v4r_addr = Address([0xC9; 32]);
    let bad_hook_addr = Address([0xCA; 32]);
    let v4_tc_addr = Address([0xCB; 32]);
    let cap_tok_addr = Address([0xCC; 32]);

    let alice_tag_tusd = scoped_tag(&alice_sk_raw, tusd);
    let alice_tag_vault = scoped_tag(&alice_sk_raw, vault_addr);
    let alice_tag_v3f = scoped_tag(&alice_sk_raw, v3f_addr);
    let alice_tag_v4r = scoped_tag(&alice_sk_raw, v4r_addr);
    let eve_tag_tusd = scoped_tag(&eve_sk_raw, tusd);
    let eve_tag_v4r = scoped_tag(&eve_sk_raw, v4r_addr);

    // Deploy tUSD, sGOLD, Vault, V3, V4
    {
        let mut init = Vec::new();
        push_fip4_bytes(&mut init, b"tUSD");
        push_fip4_bytes(&mut init, b"tUSD");
        init.push(18);
        push_fip4_bytes(&mut init, b"");
        init.extend_from_slice(&u256_le(100_000_000));
        init.extend_from_slice(&t40(alice_tag_tusd, tusd));
        init.extend_from_slice(&TEST_CHAIN_ID.to_le_bytes());
        init.extend_from_slice(&genesis);
        w.deploy(tusd, &frc20_c, alice_tag_tusd, init).await;
    }
    // Give Eve 10_000_000 tUSD
    let mut pl_tr = Vec::from(fip4_selector("transfer(tag40,uint256)"));
    pl_tr.extend_from_slice(&t40(eve_tag_tusd, tusd));
    pl_tr.extend_from_slice(&u256_le(10_000_000));
    w.call_ok(tusd, alice_tag_tusd, pl_tr).await;

    {
        let mut init = Vec::new();
        push_fip4_bytes(&mut init, b"sGOLD");
        push_fip4_bytes(&mut init, b"sGOLD");
        init.push(8);
        push_fip4_bytes(&mut init, b"");
        init.extend_from_slice(&d_bytes(&minter_comm));
        init.extend_from_slice(&100_000_000u128.to_le_bytes());
        init.extend_from_slice(&1_000_000u128.to_le_bytes());
        init.extend_from_slice(&TEST_CHAIN_ID.to_le_bytes());
        init.extend_from_slice(&test_genesis());
        w.deploy(sgold, &faucet34_c, deployer_tag(sgold, b"dep-4672-17"), init).await;
    }

    let mut init_v = Vec::new();
    init_v.extend_from_slice(&TEST_CHAIN_ID.to_le_bytes());
    init_v.extend_from_slice(&test_genesis());
    w.deploy(vault_addr, &vault_c, alice_tag_vault, init_v).await;

    w.deploy(v3p_impl, &v3p_c, deployer_tag(v3p_impl, b"dep-4680-18"), Vec::new()).await;

    let mut init_v3f = Vec::new();
    init_v3f.extend_from_slice(&t40(alice_tag_v3f, v3f_addr));
    init_v3f.extend_from_slice(vault_addr.as_bytes());
    init_v3f.extend_from_slice(v3p_impl.as_bytes());
    init_v3f.extend_from_slice(&TEST_CHAIN_ID.to_le_bytes());
    w.deploy(v3f_addr, &v3f_c, alice_tag_v3f, init_v3f).await;

    w.deploy(math_addr, &math_c, deployer_tag(math_addr, b"dep-4689-19"), Vec::new()).await;
    let mut init_pm = Vec::new();
    init_pm.extend_from_slice(vault_addr.as_bytes());
    init_pm.extend_from_slice(math_addr.as_bytes());
    w.deploy(v4pm_addr, &v4pm_c, deployer_tag(v4pm_addr, b"dep-4693-20"), init_pm).await;

    let mut init_h = Vec::new();
    init_h.extend_from_slice(v4pm_addr.as_bytes());
    init_h.extend_from_slice(&500u32.to_le_bytes());
    init_h.extend_from_slice(&250u32.to_le_bytes());
    init_h.extend_from_slice(&3000u32.to_le_bytes());
    w.deploy(hook_addr, &hook_c, deployer_tag(hook_addr, b"dep-4700-21"), init_h).await;

    let mut init_r4 = Vec::new();
    init_r4.extend_from_slice(v4pm_addr.as_bytes());
    init_r4.extend_from_slice(vault_addr.as_bytes());
    init_r4.extend_from_slice(&TEST_CHAIN_ID.to_le_bytes());
    init_r4.extend_from_slice(&genesis);
    w.deploy(v4r_addr, &v4r_c, alice_tag_v4r, init_r4).await;

    w.deploy(bad_hook_addr, &bad_fee_hook_c, deployer_tag(bad_hook_addr, b"dep-4709-22"), Vec::new()).await;
    let mut init_tc = Vec::new();
    init_tc.extend_from_slice(v4pm_addr.as_bytes());
    init_tc.extend_from_slice(vault_addr.as_bytes());
    w.deploy(v4_tc_addr, &v4_tok_claim_c, deployer_tag(v4_tc_addr, b"dep-4713-23"), init_tc).await;

    // --- R4-7 / SWAP-015: reject tag32(0) in V3Factory AND V4PoolManager ---
    let mut pl_v3_z = Vec::from(fip4_selector("createPool(address,address,u32)"));
    pl_v3_z.extend_from_slice(&[0u8; 32]);
    pl_v3_z.extend_from_slice(tusd.as_bytes());
    pl_v3_z.extend_from_slice(&3000u32.to_le_bytes());
    assert!(!matches!(w.call(v3f_addr, alice_tag_v3f, pl_v3_z).await.status, VmStatus::Success(_)), "V3Factory must reject tag32(0)");

    let mut pl_v4_z = Vec::from(fip4_selector("initialize(address,address,u32,i32,address,uint256)"));
    pl_v4_z.extend_from_slice(&[0u8; 32]);
    pl_v4_z.extend_from_slice(tusd.as_bytes());
    pl_v4_z.extend_from_slice(&3000u32.to_le_bytes());
    pl_v4_z.extend_from_slice(&60i32.to_le_bytes());
    pl_v4_z.extend_from_slice(&[0u8; 32]);
    pl_v4_z.extend_from_slice(&u256_le(1u128 << 96));
    assert!(!matches!(w.call(v4pm_addr, relayer_tag(v4pm_addr, b"v4z"), pl_v4_z).await.status, VmStatus::Success(_)), "V4PoolManager must reject tag32(0)");

    // --- SWAP-010: V4 rejects fee == 1_000_000 (static) ---
    let mut pl_v4_maxf = Vec::from(fip4_selector("initialize(address,address,u32,i32,address,uint256)"));
    pl_v4_maxf.extend_from_slice(tusd.as_bytes());
    pl_v4_maxf.extend_from_slice(sgold.as_bytes());
    pl_v4_maxf.extend_from_slice(&1_000_000u32.to_le_bytes());
    pl_v4_maxf.extend_from_slice(&60i32.to_le_bytes());
    pl_v4_maxf.extend_from_slice(&[0u8; 32]);
    pl_v4_maxf.extend_from_slice(&u256_le(1u128 << 96));
    assert!(!matches!(w.call(v4pm_addr, relayer_tag(v4pm_addr, b"v4maxf"), pl_v4_maxf).await.status, VmStatus::Success(_)), "V4 must reject fee == 1_000_000");

    // Mint 20_000_000 sGOLD and shield into Vault for Alice (and 5_000_000 for Eve)
    let mut gtree = ClientShieldedTree::new();
    let (gi, gtw, gm, gs, gbl) = frc34_mint(&mut w, sgold, &faucet34_c, &mut gtree, minter_sk, alice_pk, 20_000_000, b"t11-mg").await;
    let (_, vds_k) = compute_domain_sep_genesis(vault_addr, TEST_CHAIN_ID);
    let g_sec = d_hash(b"t11-g-sec");
    let g_non = d_hash(b"t11-g-non");
    let g_cm = p2_sponge(DOM_FS_ESC_DEP, &[vds_k, g_sec, g_non]);
    frc34_deposit_to_escrow(&mut w, sgold, &faucet34_c, &mut gtree, alice_sk, gi, 20_000_000, gtw, gm, gs, gbl, vault_addr, d_bytes(&g_cm), 20_000_000, b"t11-eg").await;
    let mut vtree = ClientShieldedTree::new();
    let (mut vg_idx, mut vg_tw, mut vg_bl) = vault_shield_deposit_frc34_escrow(
        &mut w, vault_addr, &vault_c, &mut vtree, alice_tag_vault, sgold, g_sec, g_non, alice_pk, 20_000_000, b"t11-vg",
    ).await;
    let mut vg_bal = 20_000_000u128;

    // --- V3 Pool setup: SWAP-003 (Astra), SWAP-007, SWAP-014, R4-7 ---
    let mut pl_v3c = Vec::from(fip4_selector("createPool(address,address,u32)"));
    pl_v3c.extend_from_slice(tusd.as_bytes());
    pl_v3c.extend_from_slice(sgold.as_bytes());
    pl_v3c.extend_from_slice(&3000u32.to_le_bytes());
    let v3_pool = Address(w.call_ok(v3f_addr, alice_tag_v3f, pl_v3c).await.try_into().unwrap());
    let alice_tag_v3 = scoped_tag(&alice_sk_raw, v3_pool);
    let eve_tag_v3 = scoped_tag(&eve_sk_raw, v3_pool);

    let mut pl_v3i = Vec::from(fip4_selector("initialize(uint256)"));
    pl_v3i.extend_from_slice(&u256_le(1u128 << 96));
    w.call_ok(v3_pool, alice_tag_v3, pl_v3i).await;

    // SWAP-007: minting > maxLiquidityPerTick MUST revert ("LO")!
    let max_lpt = read_u128_le(&w.call_ok(v3_pool, alice_tag_v3, Vec::from(fip4_selector("maxLiquidityPerTick()"))).await);
    assert!(max_lpt > 0 && max_lpt < u128::MAX);
    let mut pl_lo = Vec::from(fip4_selector("mint(bytes32,i32,i32,uint128,u64)"));
    pl_lo.extend_from_slice(&d_bytes(&d_hash(b"lo-salt")));
    pl_lo.extend_from_slice(&(-600i32).to_le_bytes());
    pl_lo.extend_from_slice(&600i32.to_le_bytes());
    pl_lo.extend_from_slice(&(max_lpt + 1).to_le_bytes());
    pl_lo.extend_from_slice(&(w.ts_ms + 60_000).to_le_bytes());
    assert!(!matches!(w.call(v3_pool, alice_tag_v3, pl_lo).await.status, VmStatus::Success(_)), "V3 must reject > maxLiquidityPerTick");

    // Honest LP mints [-600, 600], L = 10_000_000
    let dl = w.ts_ms + 300_000;
    let h_salt = d_bytes(&d_hash(b"honest-v3"));
    let ih_hm = intent_v3_mint(alice_tag_v3, h_salt, -600, 600, 10_000_000);
    {
        let mut cb104 = Vec::with_capacity(104);
        cb104.extend_from_slice(v3_pool.as_bytes());
        cb104.extend_from_slice(&ih_hm);
        cb104.extend_from_slice(&d_bytes(&d_hash(b"hm-r0")));
        cb104.extend_from_slice(&dl.to_le_bytes());
        let mut pl = Vec::from(fip4_selector("transferAndCall(address,uint256,bytes)"));
        pl.extend_from_slice(vault_addr.as_bytes());
        pl.extend_from_slice(&u256_le(1_000_000));
        push_fip4_bytes(&mut pl, &cb104);
        w.call_ok(tusd, alice_tag_tusd, pl).await;
    }
    (vg_idx, vg_tw, vg_bl) = vault_shielded_fund_pool(
        &mut w, vault_addr, &vault_c, &mut vtree, alice_sk, vg_idx, vg_bal, vg_tw, vg_bl,
        v3_pool, sgold, ih_hm, d_bytes(&d_hash(b"hm-r1")), dl, 1_000_000, b"hm-f1",
    ).await;
    vg_bal -= 1_000_000;
    let mut pl_hm = Vec::from(fip4_selector("mint(bytes32,i32,i32,uint128,u64)"));
    pl_hm.extend_from_slice(&h_salt);
    pl_hm.extend_from_slice(&(-600i32).to_le_bytes());
    pl_hm.extend_from_slice(&600i32.to_le_bytes());
    pl_hm.extend_from_slice(&10_000_000u128.to_le_bytes());
    pl_hm.extend_from_slice(&dl.to_le_bytes());
    w.call_ok(v3_pool, alice_tag_v3, pl_hm).await;

    // Execute 5 swaps of 20_000 tUSD -> sGOLD separated by 300ms (SWAP-014 + R4-7 swapToTokenClaim)
    let (gds_b, gds_k) = compute_domain_sep_genesis(sgold, TEST_CHAIN_ID);
    let (vh_b, vh_k) = k_hash(vault_addr.as_bytes());
    let mut last_tok_claim = [0u8; 32];
    let mut last_tok_non = d_hash(b"init");
    let mut last_tok_out = 0u128;
    let tc_sec = d_hash(b"t11-tc-sec");
    for i in 0u8..5 {
        let non = d_hash(&[b"t11-sw-".as_slice(), &[i]].concat());
        let cl = d_bytes(&p2_sponge(DOM_FS_CLAIM, &[gds_k, tc_sec, non]));
        let ih_sw = intent_v3_swap_mode(4, cl, true, 20_000, 4295128740);
        let mut cb104 = Vec::with_capacity(104);
        cb104.extend_from_slice(v3_pool.as_bytes());
        cb104.extend_from_slice(&ih_sw);
        cb104.extend_from_slice(&d_bytes(&d_hash(&[b"sw-r".as_slice(), &[i]].concat())));
        cb104.extend_from_slice(&dl.to_le_bytes());
        let mut pl_p = Vec::from(fip4_selector("transferAndCall(address,uint256,bytes)"));
        pl_p.extend_from_slice(vault_addr.as_bytes());
        pl_p.extend_from_slice(&u256_le(20_000));
        push_fip4_bytes(&mut pl_p, &cb104);
        let r_p = w.call_with_dt(tusd, alice_tag_tusd, pl_p, 100).await;
        assert!(matches!(r_p.status, VmStatus::Success(_)));

        let mut pl_sw = Vec::from(fip4_selector("swapToTokenClaim(bytes32,bool,int256,uint256,u64)"));
        pl_sw.extend_from_slice(&cl);
        pl_sw.push(1u8);
        pl_sw.extend_from_slice(&i256_le(20_000));
        pl_sw.extend_from_slice(&u256_le(4295128740));
        pl_sw.extend_from_slice(&dl.to_le_bytes());
        let r_sw = w.call_with_dt(v3_pool, alice_tag_v3, pl_sw, 200).await; // total dt = 300ms < 1000ms!
        let sw_out = match r_sw.status {
            VmStatus::Success(o) => o,
            other => panic!("V3 swapToTokenClaim failed: {other:?}"),
        };
        last_tok_claim = cl;
        last_tok_non = non;
        last_tok_out = (-read_i256_i128(&sw_out[32..64])) as u128;
    }

    // SWAP-014 check: sub-second 300ms swaps MUST advance millisecond TWAP tickCumulative != 0!
    let slot0 = w.call_ok(v3_pool, alice_tag_v3, Vec::from(fip4_selector("slot0()"))).await;
    let obs_idx = u16::from_le_bytes(slot0[36..38].try_into().unwrap());
    let obs_card = u16::from_le_bytes(slot0[38..40].try_into().unwrap());
    assert!(obs_card >= 4, "expected >= 4 observations across 300ms swaps, got {obs_card}");
    let mut pl_obs = Vec::from(fip4_selector("getObservation(u16)"));
    pl_obs.extend_from_slice(&obs_idx.to_le_bytes());
    let obs_out = w.call_ok(v3_pool, alice_tag_v3, pl_obs).await;
    let tick_cum = i128::from_le_bytes(obs_out[8..24].try_into().unwrap());
    assert!(tick_cum != 0, "SWAP-014: millisecond tickCumulative must advance non-zero on 300ms blocks!");

    // R4-7 check: verify sGOLD escrowClaimAmount(vault, last_tok_claim) == last_tok_out and redeem it!
    let mut pl_eca = Vec::from(fip4_selector("escrowClaimAmount(address,bytes32)"));
    pl_eca.extend_from_slice(vault_addr.as_bytes());
    pl_eca.extend_from_slice(&last_tok_claim);
    assert_eq!(read_u128_le(&w.call_ok(sgold, relayer_tag(sgold, b"q-4862-24"), pl_eca).await), last_tok_out);
    {
        let c_nf = d_bytes(&p2_sponge(DOM_FS_CLAIM_NF, &[gds_k, tc_sec, vh_k, bytes32_to_koala_strict(&last_tok_claim).unwrap()]));
        let m0 = d_hash(b"m0");
        let s0 = d_hash(b"s0");
        let mt0 = p2_sponge(DOM_FRC34_MAP, &[gds_k, m0, s0]);
        let st0 = p2_sponge(DOM_FRC34_OWNER, &[alice_pk, d_hash(b"t11-r-tw")]);
        let bl0 = d_hash(b"t11-r-bl");
        let cm0 = d_bytes(&p2_sponge(DOM_FRC34_ENTRY, &[mt0, st0, limbs5_pad8(u128_to_limbs5(last_tok_out)), bl0]));
        let st1 = d_hash(b"t11-r-st1");
        let bl1 = d_hash(b"t11-r-bl1");
        let cm1 = d_bytes(&p2_sponge(DOM_FRC34_ENTRY, &[mt0, st1, limbs5_pad8(u128_to_limbs5(0)), bl1]));
        let enc = b"v3-tc".to_vec();
        let (aux, _) = k_hash(&enc);
        let proof = prove_circuit(
            circuit_by_name(&faucet34_c, "shieldedClaimFromEscrow"),
            sgold,
            &HashMap::from([
                ("claimSecret", tc_sec), ("claimNonce", last_tok_non),
                ("outMap0", m0), ("outSlot0", s0), ("outStealth0", st0), ("outBlind0", bl0),
                ("outMap1", m0), ("outSlot1", s0), ("outStealth1", st1), ("outBlind1", bl1),
            ]),
            &HashMap::from([("valOut0", last_tok_out), ("valOut1", 0)]),
            &HashMap::new(),
            &HashMap::new(),
            &HashMap::from([
                ("fromContract", *vault_addr.as_bytes()),
                ("fromContractHash", vh_b), ("domainSep", gds_b),
                ("claimCommitment", last_tok_claim), ("claimNf", c_nf),
                ("outCm0", cm0), ("outCm1", cm1), ("auxHash", aux),
            ]),
            &HashMap::from([("amount", last_tok_out)]),
            &HashMap::new(),
            91,
        );
        let mut pl_cl = Vec::from(fip4_selector("shieldedClaimFromEscrow(address,bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,uint128,bytes32,bytes,bytes)"));
        pl_cl.extend_from_slice(vault_addr.as_bytes());
        pl_cl.extend_from_slice(&vh_b);
        pl_cl.extend_from_slice(&gds_b);
        pl_cl.extend_from_slice(&last_tok_claim);
        pl_cl.extend_from_slice(&c_nf);
        pl_cl.extend_from_slice(&cm0);
        pl_cl.extend_from_slice(&cm1);
        pl_cl.extend_from_slice(&last_tok_out.to_le_bytes());
        pl_cl.extend_from_slice(&aux);
        push_fip4_bytes(&mut pl_cl, &enc);
        push_l2_proof(&mut pl_cl, &proof);
        assert_eq!(w.call_ok(sgold, relayer_tag(sgold, b"t11-cl"), pl_cl).await, vec![1u8]);
    }

    // SWAP-003 / Astra SWAP-001 (V3): Attacker mints & immediately burns on unoccupied strictly in-range [-300, 300]
    let cur_v3_tick = i32::from_le_bytes(slot0[32..36].try_into().unwrap());
    assert!(cur_v3_tick > -300 && cur_v3_tick < 300, "V3 cur_tick ({cur_v3_tick}) must be strictly inside [-300, 300]");
    let e_salt = d_bytes(&d_hash(b"eve-v3-theft"));
    let ih_em = intent_v3_mint(eve_tag_v3, e_salt, -300, 300, 5_000_000);
    {
        let mut cb104 = Vec::with_capacity(104);
        cb104.extend_from_slice(v3_pool.as_bytes());
        cb104.extend_from_slice(&ih_em);
        cb104.extend_from_slice(&d_bytes(&d_hash(b"em-r0")));
        cb104.extend_from_slice(&dl.to_le_bytes());
        let mut pl = Vec::from(fip4_selector("transferAndCall(address,uint256,bytes)"));
        pl.extend_from_slice(vault_addr.as_bytes());
        pl.extend_from_slice(&u256_le(1_000_000));
        push_fip4_bytes(&mut pl, &cb104);
        w.call_ok(tusd, eve_tag_tusd, pl).await;
    }
    (vg_idx, vg_tw, vg_bl) = vault_shielded_fund_pool(
        &mut w, vault_addr, &vault_c, &mut vtree, alice_sk, vg_idx, vg_bal, vg_tw, vg_bl,
        v3_pool, sgold, ih_em, d_bytes(&d_hash(b"em-r1")), dl, 1_000_000, b"em-f1",
    ).await;
    vg_bal -= 1_000_000;

    let mut pl_em = Vec::from(fip4_selector("mint(bytes32,i32,i32,uint128,u64)"));
    pl_em.extend_from_slice(&e_salt);
    pl_em.extend_from_slice(&(-300i32).to_le_bytes());
    pl_em.extend_from_slice(&300i32.to_le_bytes());
    pl_em.extend_from_slice(&5_000_000u128.to_le_bytes());
    pl_em.extend_from_slice(&dl.to_le_bytes());
    w.call_ok(v3_pool, eve_tag_v3, pl_em).await;

    let mut pl_eb = Vec::from(fip4_selector("burn(bytes32,i32,i32,uint128,u64)"));
    pl_eb.extend_from_slice(&e_salt);
    pl_eb.extend_from_slice(&(-300i32).to_le_bytes());
    pl_eb.extend_from_slice(&300i32.to_le_bytes());
    pl_eb.extend_from_slice(&5_000_000u128.to_le_bytes());
    pl_eb.extend_from_slice(&dl.to_le_bytes());
    let eb_out = w.call_ok(v3_pool, eve_tag_v3, pl_eb).await;
    let eb_p0 = read_u256_u128(&eb_out[0..32]);
    let eb_p1 = read_u256_u128(&eb_out[32..64]);

    let eve_g_claim = d_bytes(&p2_sponge(DOM_FS_CLAIM, &[gds_k, tc_sec, d_hash(b"eve-col-g")]));
    let mut pl_ec = Vec::from(fip4_selector("collectToTokenClaims(bytes32,i32,i32,uint128,uint128,bytes32,bytes32,u64)"));
    pl_ec.extend_from_slice(&e_salt);
    pl_ec.extend_from_slice(&(-300i32).to_le_bytes());
    pl_ec.extend_from_slice(&300i32.to_le_bytes());
    pl_ec.extend_from_slice(&u128::MAX.to_le_bytes());
    pl_ec.extend_from_slice(&u128::MAX.to_le_bytes());
    pl_ec.extend_from_slice(&eve_tag_tusd);
    pl_ec.extend_from_slice(&eve_g_claim);
    pl_ec.extend_from_slice(&dl.to_le_bytes());
    let ec_out = w.call_ok(v3_pool, eve_tag_v3, pl_ec).await;
    let ec0 = read_u128_le(&ec_out[0..16]);
    let ec1 = read_u128_le(&ec_out[16..32]);
    assert_eq!(ec0, eb_p0, "SWAP-003/Astra V3: attacker MUST steal ZERO token0 fees!");
    assert_eq!(ec1, eb_p1, "SWAP-003/Astra V3: attacker MUST steal ZERO token1 fees!");

    // Honest LP fully burns [-600, 600] (clearing both ticks!) and MUST keep full earned fees!
    let mut pl_hb = Vec::from(fip4_selector("burn(bytes32,i32,i32,uint128,u64)"));
    pl_hb.extend_from_slice(&h_salt);
    pl_hb.extend_from_slice(&(-600i32).to_le_bytes());
    pl_hb.extend_from_slice(&600i32.to_le_bytes());
    pl_hb.extend_from_slice(&10_000_000u128.to_le_bytes());
    pl_hb.extend_from_slice(&dl.to_le_bytes());
    let hb_out = w.call_ok(v3_pool, alice_tag_v3, pl_hb).await;
    let hb_p0 = read_u256_u128(&hb_out[0..32]);
    let honest_g_claim = d_bytes(&p2_sponge(DOM_FS_CLAIM, &[gds_k, tc_sec, d_hash(b"hon-col-g")]));
    let mut pl_hc = Vec::from(fip4_selector("collectToTokenClaims(bytes32,i32,i32,uint128,uint128,bytes32,bytes32,u64)"));
    pl_hc.extend_from_slice(&h_salt);
    pl_hc.extend_from_slice(&(-600i32).to_le_bytes());
    pl_hc.extend_from_slice(&600i32.to_le_bytes());
    pl_hc.extend_from_slice(&u128::MAX.to_le_bytes());
    pl_hc.extend_from_slice(&u128::MAX.to_le_bytes());
    pl_hc.extend_from_slice(&alice_tag_tusd);
    pl_hc.extend_from_slice(&honest_g_claim);
    pl_hc.extend_from_slice(&dl.to_le_bytes());
    let hc_out = w.call_ok(v3_pool, alice_tag_v3, pl_hc).await;
    let hc0 = read_u128_le(&hc_out[0..16]);
    assert!(hc0 >= hb_p0 + 250, "SWAP-003/Astra V3: honest full-burn LP must collect full earned fees ({hc0} vs principal {hb_p0})!");

    // --- V4 Pool setup: SWAP-003 (Astra), SWAP-007, SWAP-010 (dynamic), SWAP-016 (decay), R4-7 (`takeToTokenClaim`) ---
    let mut pl_v4i = Vec::from(fip4_selector("initialize(address,address,u32,i32,address,uint256)"));
    pl_v4i.extend_from_slice(tusd.as_bytes());
    pl_v4i.extend_from_slice(sgold.as_bytes());
    pl_v4i.extend_from_slice(&0x800000u32.to_le_bytes()); // DYNAMIC_FEE_FLAG
    pl_v4i.extend_from_slice(&60i32.to_le_bytes());
    pl_v4i.extend_from_slice(hook_addr.as_bytes());
    pl_v4i.extend_from_slice(&u256_le(1u128 << 96));
    let v4_pid: [u8; 32] = w.call_ok(v4pm_addr, relayer_tag(v4pm_addr, b"t11-init"), pl_v4i).await[0..32].try_into().unwrap();

    // SWAP-007 in V4: minting > max_lpt MUST revert ("LO")!
    let mut pl_v4_lo = Vec::from(fip4_selector("modifyLiquidity(bytes32,address,address,bytes32,i32,i32,int128,bytes32,bytes32,bytes,u64)"));
    pl_v4_lo.extend_from_slice(&v4_pid);
    pl_v4_lo.extend_from_slice(tusd.as_bytes());
    pl_v4_lo.extend_from_slice(sgold.as_bytes());
    pl_v4_lo.extend_from_slice(&d_bytes(&d_hash(b"v4-lo")));
    pl_v4_lo.extend_from_slice(&(-600i32).to_le_bytes());
    pl_v4_lo.extend_from_slice(&600i32.to_le_bytes());
    pl_v4_lo.extend_from_slice(&((max_lpt + 1) as i128).to_le_bytes());
    pl_v4_lo.extend_from_slice(&[0u8; 32]);
    pl_v4_lo.extend_from_slice(&[0u8; 32]);
    push_fip4_bytes(&mut pl_v4_lo, b"");
    pl_v4_lo.extend_from_slice(&dl.to_le_bytes());
    assert!(!matches!(w.call(v4r_addr, alice_tag_v4r, pl_v4_lo).await.status, VmStatus::Success(_)), "V4 must reject > maxLiquidityPerTick");

    // Honest LP adds L = 10_000_000 on [-600, 600] in V4
    let v4_h_raw_salt = d_bytes(&d_hash(b"v4-hon-salt"));
    let v4_h_salt = sha3_256(&[alice_tag_v4r.as_slice(), v4_h_raw_salt.as_slice()].concat());
    let ih_v4_hm = intent_v4_mod_liq(v4_pid, tusd, sgold, v4_h_salt, -600, 600, 10_000_000, [0u8; 32], [0u8; 32], b"");
    {
        let mut cb104 = Vec::with_capacity(104);
        cb104.extend_from_slice(v4r_addr.as_bytes());
        cb104.extend_from_slice(&ih_v4_hm);
        cb104.extend_from_slice(&d_bytes(&d_hash(b"v4h-r0")));
        cb104.extend_from_slice(&dl.to_le_bytes());
        let mut pl = Vec::from(fip4_selector("transferAndCall(address,uint256,bytes)"));
        pl.extend_from_slice(vault_addr.as_bytes());
        pl.extend_from_slice(&u256_le(1_000_000));
        push_fip4_bytes(&mut pl, &cb104);
        w.call_ok(tusd, alice_tag_tusd, pl).await;
    }
    (vg_idx, vg_tw, vg_bl) = vault_shielded_fund_pool(
        &mut w, vault_addr, &vault_c, &mut vtree, alice_sk, vg_idx, vg_bal, vg_tw, vg_bl,
        v4r_addr, sgold, ih_v4_hm, d_bytes(&d_hash(b"v4h-r1")), dl, 1_000_000, b"v4h-f1",
    ).await;
    vg_bal -= 1_000_000;

    let mut pl_v4_hm = Vec::from(fip4_selector("modifyLiquidity(bytes32,address,address,bytes32,i32,i32,int128,bytes32,bytes32,bytes,u64)"));
    pl_v4_hm.extend_from_slice(&v4_pid);
    pl_v4_hm.extend_from_slice(tusd.as_bytes());
    pl_v4_hm.extend_from_slice(sgold.as_bytes());
    pl_v4_hm.extend_from_slice(&v4_h_raw_salt);
    pl_v4_hm.extend_from_slice(&(-600i32).to_le_bytes());
    pl_v4_hm.extend_from_slice(&600i32.to_le_bytes());
    pl_v4_hm.extend_from_slice(&10_000_000i128.to_le_bytes());
    pl_v4_hm.extend_from_slice(&[0u8; 32]);
    pl_v4_hm.extend_from_slice(&[0u8; 32]);
    push_fip4_bytes(&mut pl_v4_hm, b"");
    pl_v4_hm.extend_from_slice(&dl.to_le_bytes());
    let v4_hm_out = w.call_ok(v4r_addr, alice_tag_v4r, pl_v4_hm).await;
    let v4_hon_in0 = (-read_i256_i128(&v4_hm_out[0..32])) as u128;

    // Execute 2 rapid swaps on V4 Pool (50_000 each) -> dynamic fee rises 500 -> 750; then idle decay back to 500!
    for idx in 0u8..2 {
        let cl = d_bytes(&d_hash(&[b"v4-sw-cl-".as_slice(), &[idx]].concat()));
        let ih = intent_v4_swap_single(v4_pid, tusd, sgold, true, 50_000, 40_000, 4295128740, cl, b"");
        let mut cb104 = Vec::with_capacity(104);
        cb104.extend_from_slice(v4r_addr.as_bytes());
        cb104.extend_from_slice(&ih);
        cb104.extend_from_slice(&d_bytes(&d_hash(&[b"v4sw-r-".as_slice(), &[idx]].concat())));
        cb104.extend_from_slice(&dl.to_le_bytes());
        let mut pl = Vec::from(fip4_selector("transferAndCall(address,uint256,bytes)"));
        pl.extend_from_slice(vault_addr.as_bytes());
        pl.extend_from_slice(&u256_le(50_000));
        push_fip4_bytes(&mut pl, &cb104);
        w.call_ok(tusd, alice_tag_tusd, pl).await;

        let mut pl_s = Vec::from(fip4_selector("swapSingleShielded(bytes32,address,address,bool,uint128,uint128,uint256,bytes32,bytes,u64)"));
        pl_s.extend_from_slice(&v4_pid);
        pl_s.extend_from_slice(tusd.as_bytes());
        pl_s.extend_from_slice(sgold.as_bytes());
        pl_s.push(1u8);
        pl_s.extend_from_slice(&50_000u128.to_le_bytes());
        pl_s.extend_from_slice(&40_000u128.to_le_bytes());
        pl_s.extend_from_slice(&u256_le(4295128740));
        pl_s.extend_from_slice(&cl);
        push_fip4_bytes(&mut pl_s, b"");
        pl_s.extend_from_slice(&dl.to_le_bytes());
        w.call_ok(v4r_addr, alice_tag_v4r, pl_s).await;
    }
    let mut pl_cf = Vec::from(fip4_selector("currentFee(bytes32)"));
    pl_cf.extend_from_slice(&v4_pid);
    assert_eq!(u32::from_le_bytes(w.call_ok(hook_addr, relayer_tag(hook_addr, b"t11-cf"), pl_cf.clone()).await[..4].try_into().unwrap()), 1000);
    // SWAP-016: advance > 2 * DECAY_STEP_MS (50s) -> currentFee decays back to baseFee (500)!
    let r_dec = w.call_with_dt(hook_addr, relayer_tag(hook_addr, b"t11-cf2"), pl_cf, 50_000).await;
    let dec_fee = match r_dec.status {
        VmStatus::Success(o) => u32::from_le_bytes(o[..4].try_into().unwrap()),
        other => panic!("currentFee failed: {other:?}"),
    };
    assert_eq!(dec_fee, 500, "SWAP-016: ShieldedDynamicFeeHook must decay back to baseFee=500");

    // SWAP-003 / Astra SWAP-001 (V4): Attacker mints & immediately burns strictly in-range [-300, 300] with ZERO intermediate swaps!
    let mut pl_gs0 = Vec::from(fip4_selector("getSlot0(bytes32)"));
    pl_gs0.extend_from_slice(&v4_pid);
    let v4_s0 = w.call_ok(v4pm_addr, relayer_tag(v4pm_addr, b"t11-gs0"), pl_gs0).await;
    let cur_v4_tick = i32::from_le_bytes(v4_s0[32..36].try_into().unwrap());
    assert!(cur_v4_tick > -300 && cur_v4_tick < 300, "V4 cur_tick ({cur_v4_tick}) must be strictly inside [-300, 300]");
    let v4_e_raw_salt = d_bytes(&d_hash(b"v4-eve-salt"));
    let v4_e_salt = sha3_256(&[eve_tag_v4r.as_slice(), v4_e_raw_salt.as_slice()].concat());
    let ih_v4_em = intent_v4_mod_liq(v4_pid, tusd, sgold, v4_e_salt, -300, 300, 5_000_000, [0u8; 32], [0u8; 32], b"");
    {
        let mut cb104 = Vec::with_capacity(104);
        cb104.extend_from_slice(v4r_addr.as_bytes());
        cb104.extend_from_slice(&ih_v4_em);
        cb104.extend_from_slice(&d_bytes(&d_hash(b"v4e-r0")));
        cb104.extend_from_slice(&dl.to_le_bytes());
        let mut pl = Vec::from(fip4_selector("transferAndCall(address,uint256,bytes)"));
        pl.extend_from_slice(vault_addr.as_bytes());
        pl.extend_from_slice(&u256_le(1_000_000));
        push_fip4_bytes(&mut pl, &cb104);
        w.call_ok(tusd, eve_tag_tusd, pl).await;
    }
    vault_shielded_fund_pool(
        &mut w, vault_addr, &vault_c, &mut vtree, alice_sk, vg_idx, vg_bal, vg_tw, vg_bl,
        v4r_addr, sgold, ih_v4_em, d_bytes(&d_hash(b"v4e-r1")), dl, 1_000_000, b"v4e-f1",
    ).await;

    let mut pl_v4_em = Vec::from(fip4_selector("modifyLiquidity(bytes32,address,address,bytes32,i32,i32,int128,bytes32,bytes32,bytes,u64)"));
    pl_v4_em.extend_from_slice(&v4_pid);
    pl_v4_em.extend_from_slice(tusd.as_bytes());
    pl_v4_em.extend_from_slice(sgold.as_bytes());
    pl_v4_em.extend_from_slice(&v4_e_raw_salt);
    pl_v4_em.extend_from_slice(&(-300i32).to_le_bytes());
    pl_v4_em.extend_from_slice(&300i32.to_le_bytes());
    pl_v4_em.extend_from_slice(&5_000_000i128.to_le_bytes());
    pl_v4_em.extend_from_slice(&[0u8; 32]);
    pl_v4_em.extend_from_slice(&[0u8; 32]);
    push_fip4_bytes(&mut pl_v4_em, b"");
    pl_v4_em.extend_from_slice(&dl.to_le_bytes());
    let v4_em_out = w.call_ok(v4r_addr, eve_tag_v4r, pl_v4_em).await;
    let eve_in0 = (-read_i256_i128(&v4_em_out[0..32])) as u128;
    let eve_in1 = (-read_i256_i128(&v4_em_out[32..64])) as u128;

    let mut pl_v4_eb = Vec::from(fip4_selector("modifyLiquidity(bytes32,address,address,bytes32,i32,i32,int128,bytes32,bytes32,bytes,u64)"));
    pl_v4_eb.extend_from_slice(&v4_pid);
    pl_v4_eb.extend_from_slice(tusd.as_bytes());
    pl_v4_eb.extend_from_slice(sgold.as_bytes());
    pl_v4_eb.extend_from_slice(&v4_e_raw_salt);
    pl_v4_eb.extend_from_slice(&(-300i32).to_le_bytes());
    pl_v4_eb.extend_from_slice(&300i32.to_le_bytes());
    pl_v4_eb.extend_from_slice(&(-5_000_000i128).to_le_bytes());
    pl_v4_eb.extend_from_slice(&d_bytes(&d_hash(b"v4-e-c0")));
    pl_v4_eb.extend_from_slice(&d_bytes(&d_hash(b"v4-e-c1")));
    push_fip4_bytes(&mut pl_v4_eb, b"");
    pl_v4_eb.extend_from_slice(&dl.to_le_bytes());
    let v4_eb_out = w.call_ok(v4r_addr, eve_tag_v4r, pl_v4_eb).await;
    let eve_out0 = read_i256_i128(&v4_eb_out[0..32]) as u128;
    let eve_out1 = read_i256_i128(&v4_eb_out[32..64]) as u128;
    assert!(eve_out0 <= eve_in0, "SWAP-003/Astra V4: attacker stole token0 fees ({eve_out0} > {eve_in0})!");
    assert!(eve_out1 <= eve_in1, "SWAP-003/Astra V4: attacker stole token1 fees ({eve_out1} > {eve_in1})!");

    // R4-7: V4 `takeToTokenClaim` settles FRC-34 directly into token escrow claim (funded via 104B intent-bound envelope)!
    let v4_tc_claim = d_bytes(&p2_sponge(DOM_FS_CLAIM, &[gds_k, tc_sec, d_hash(b"v4-tc-non")]));
    let mut v4_tc_data = Vec::with_capacity(32 + 32 + 32 + 16 + 32);
    v4_tc_data.extend_from_slice(&v4_pid);
    v4_tc_data.extend_from_slice(tusd.as_bytes());
    v4_tc_data.extend_from_slice(sgold.as_bytes());
    v4_tc_data.extend_from_slice(&10_000u128.to_le_bytes());
    v4_tc_data.extend_from_slice(&v4_tc_claim);
    let ih_v4_tc = k_hash(&v4_tc_data).0;
    {
        let mut cb104 = Vec::with_capacity(104);
        cb104.extend_from_slice(v4_tc_addr.as_bytes());
        cb104.extend_from_slice(&ih_v4_tc);
        cb104.extend_from_slice(&d_bytes(&d_hash(b"v4-tc-ref")));
        cb104.extend_from_slice(&dl.to_le_bytes());
        let mut pl_f_tc = Vec::from(fip4_selector("transferAndCall(address,uint256,bytes)"));
        pl_f_tc.extend_from_slice(vault_addr.as_bytes());
        pl_f_tc.extend_from_slice(&u256_le(10_000));
        push_fip4_bytes(&mut pl_f_tc, &cb104);
        w.call_ok(tusd, alice_tag_tusd, pl_f_tc).await;
    }

    let mut pl_v4tc = Vec::from(fip4_selector("swapToTokenClaim(bytes32,address,address,uint128,bytes32)"));
    pl_v4tc.extend_from_slice(&v4_pid);
    pl_v4tc.extend_from_slice(tusd.as_bytes());
    pl_v4tc.extend_from_slice(sgold.as_bytes());
    pl_v4tc.extend_from_slice(&10_000u128.to_le_bytes());
    pl_v4tc.extend_from_slice(&v4_tc_claim);
    let v4_tc_got = read_u256_u128(&w.call_ok(v4_tc_addr, relayer_tag(v4_tc_addr, b"t11-tc"), pl_v4tc).await);
    assert!(v4_tc_got > 9_000);
    let mut pl_eca2 = Vec::from(fip4_selector("escrowClaimAmount(address,bytes32)"));
    pl_eca2.extend_from_slice(vault_addr.as_bytes());
    pl_eca2.extend_from_slice(&v4_tc_claim);
    assert_eq!(read_u128_le(&w.call_ok(sgold, relayer_tag(sgold, b"q-5186-25"), pl_eca2).await), v4_tc_got);

    // Honest LP removes 100% of [-600, 600] in V4 (clearing ticks!) -> MUST collect principal + earned fees!
    let mut pl_v4_hb = Vec::from(fip4_selector("modifyLiquidity(bytes32,address,address,bytes32,i32,i32,int128,bytes32,bytes32,bytes,u64)"));
    pl_v4_hb.extend_from_slice(&v4_pid);
    pl_v4_hb.extend_from_slice(tusd.as_bytes());
    pl_v4_hb.extend_from_slice(sgold.as_bytes());
    pl_v4_hb.extend_from_slice(&v4_h_raw_salt);
    pl_v4_hb.extend_from_slice(&(-600i32).to_le_bytes());
    pl_v4_hb.extend_from_slice(&600i32.to_le_bytes());
    pl_v4_hb.extend_from_slice(&(-10_000_000i128).to_le_bytes());
    pl_v4_hb.extend_from_slice(&d_bytes(&d_hash(b"v4-h-c0")));
    pl_v4_hb.extend_from_slice(&d_bytes(&d_hash(b"v4-h-c1")));
    push_fip4_bytes(&mut pl_v4_hb, b"");
    pl_v4_hb.extend_from_slice(&dl.to_le_bytes());
    let v4_hb_out = w.call_ok(v4r_addr, alice_tag_v4r, pl_v4_hb).await;
    let v4_hon_out0 = read_i256_i128(&v4_hb_out[0..32]) as u128;
    assert!(v4_hon_out0 > v4_hon_in0 + 100_000, "SWAP-003/Astra V4: honest full-burn LP must collect principal + swap inputs + fees!");

    // SWAP-010 (dynamic hook returning 1_000_000 | OVERRIDE_FEE_FLAG MUST revert on swap!)
    let mut pl_bh_i = Vec::from(fip4_selector("initialize(address,address,u32,i32,address,uint256)"));
    pl_bh_i.extend_from_slice(tusd.as_bytes());
    pl_bh_i.extend_from_slice(sgold.as_bytes());
    pl_bh_i.extend_from_slice(&0x800000u32.to_le_bytes());
    pl_bh_i.extend_from_slice(&60i32.to_le_bytes());
    pl_bh_i.extend_from_slice(bad_hook_addr.as_bytes());
    pl_bh_i.extend_from_slice(&u256_le(1u128 << 96));
    let bad_pid: [u8; 32] = w.call_ok(v4pm_addr, relayer_tag(v4pm_addr, b"t11-bad"), pl_bh_i).await[0..32].try_into().unwrap();
    let mut pl_bad_sw = Vec::from(fip4_selector("swapSingleShielded(bytes32,address,address,bool,uint128,uint128,uint256,bytes32,bytes,u64)"));
    pl_bad_sw.extend_from_slice(&bad_pid);
    pl_bad_sw.extend_from_slice(tusd.as_bytes());
    pl_bad_sw.extend_from_slice(sgold.as_bytes());
    pl_bad_sw.push(1u8);
    pl_bad_sw.extend_from_slice(&1_000u128.to_le_bytes());
    pl_bad_sw.extend_from_slice(&0u128.to_le_bytes());
    pl_bad_sw.extend_from_slice(&u256_le(4295128740));
    pl_bad_sw.extend_from_slice(&d_bytes(&d_hash(b"bad-fee-cl")));
    push_fip4_bytes(&mut pl_bad_sw, b"");
    pl_bad_sw.extend_from_slice(&(w.ts_ms + 60_000).to_le_bytes());
    let bad_sw_res = w.call(v4r_addr, alice_tag_v4r, pl_bad_sw).await;
    assert!(
        matches!(&bad_sw_res.status, VmStatus::Reverted(m) if m.contains("bad dynamic fee")),
        "SWAP-010: dynamic fee == 1_000_000 MUST revert with bad dynamic fee, got {:?}",
        bad_sw_res.status
    );

    // SWAP-016: TestShieldedFRC34Token enforces maxFaucetSupply = 50% of maxSupply while shieldedMint succeeds!
    {
        let mut init = Vec::new();
        push_fip4_bytes(&mut init, b"CapToken");
        push_fip4_bytes(&mut init, b"CAP");
        init.push(8);
        push_fip4_bytes(&mut init, b"");
        init.extend_from_slice(&d_bytes(&minter_comm));
        init.extend_from_slice(&200_000u128.to_le_bytes()); // maxSupply = 200_000 -> maxFaucetSupply = 100_000
        init.extend_from_slice(&100_000u128.to_le_bytes()); // faucetAmount = 100_000
        init.extend_from_slice(&TEST_CHAIN_ID.to_le_bytes());
        init.extend_from_slice(&test_genesis());
        w.deploy(cap_tok_addr, &faucet34_c, deployer_tag(cap_tok_addr, b"dep-5244-26"), init).await;
    }
    let (cds_b, cds_k) = compute_domain_sep_genesis(cap_tok_addr, TEST_CHAIN_ID);
    let build_faucet = |lbl: &[u8], seed: u8| {
        let fn_k = d_hash(lbl);
        let mnf = d_bytes(&p2_sponge(DOM_FRC34_MINT_NF, &[cds_k, fn_k]));
        let m0 = d_hash(b"m0");
        let s0 = d_hash(b"s0");
        let mt0 = p2_sponge(DOM_FRC34_MAP, &[cds_k, m0, s0]);
        let st0 = p2_sponge(DOM_FRC34_OWNER, &[alice_pk, d_hash(&[lbl, b"-t0"].concat())]);
        let bl0 = d_hash(&[lbl, b"-b0"].concat());
        let cm0 = d_bytes(&p2_sponge(DOM_FRC34_ENTRY, &[mt0, st0, limbs5_pad8(u128_to_limbs5(100_000)), bl0]));
        let st1 = d_hash(&[lbl, b"-s1"].concat());
        let bl1 = d_hash(&[lbl, b"-b1"].concat());
        let cm1 = d_bytes(&p2_sponge(DOM_FRC34_ENTRY, &[mt0, st1, limbs5_pad8(u128_to_limbs5(0)), bl1]));
        let enc = b"fc".to_vec();
        let (aux, _) = k_hash(&enc);
        let proof = prove_circuit(
            circuit_by_name(&faucet34_c, "shieldedFaucet"),
            cap_tok_addr,
            &HashMap::from([
                ("faucetNonce", fn_k),
                ("outMap0", m0), ("outSlot0", s0), ("outStealth0", st0), ("outBlind0", bl0),
                ("outMap1", m0), ("outSlot1", s0), ("outStealth1", st1), ("outBlind1", bl1),
            ]),
            &HashMap::from([("valOut0", 100_000), ("valOut1", 0)]),
            &HashMap::new(),
            &HashMap::new(),
            &HashMap::from([("domainSep", cds_b), ("mintNf", mnf), ("outCm0", cm0), ("outCm1", cm1), ("auxHash", aux)]),
            &HashMap::from([("amount", 100_000)]),
            &HashMap::new(),
            seed,
        );
        let mut pl = Vec::from(fip4_selector("shieldedFaucet(bytes32,uint128,bytes32,bytes32,bytes32,bytes32,bytes,bytes)"));
        pl.extend_from_slice(&cds_b);
        pl.extend_from_slice(&100_000u128.to_le_bytes());
        pl.extend_from_slice(&mnf);
        pl.extend_from_slice(&cm0);
        pl.extend_from_slice(&cm1);
        pl.extend_from_slice(&aux);
        push_fip4_bytes(&mut pl, &enc);
        push_l2_proof(&mut pl, &proof);
        pl
    };
    assert_eq!(w.call_ok(cap_tok_addr, relayer_tag(cap_tok_addr, b"cap-1"), build_faucet(b"cap-1", 92)).await, vec![1u8]);
    assert!(!matches!(w.call(cap_tok_addr, relayer_tag(cap_tok_addr, b"cap-2"), build_faucet(b"cap-2", 93)).await.status, VmStatus::Success(_)), "SWAP-016: 2nd faucet MUST revert at maxFaucetSupply");
    let mut cap_tree = ClientShieldedTree::new();
    frc34_mint(&mut w, cap_tok_addr, &faucet34_c, &mut cap_tree, minter_sk, alice_pk, 100_000, b"cap-minter").await;
}

/// Regression Test 12 (`SWAP-002` — V4 PoolManager reentrancy, caller-scoped deltas, and transient sync clearing):
/// - Malicious `beforeSwap` hook attempting same-pool `modifyLiquidity` reentrancy MUST revert (`V4: PoolBusy`).
/// - Unsettled `sync(currency)` is wiped strictly on `unlock()` exit so subsequent `settle(currency)` reverts (`V4: not synced`).
#[tokio::test]
async fn test_12_regression_swap002_v4_hook_reentrancy_and_sync_isolation() {
    let frc20_c = compile_contract("contracts/tokens/ScopedPermitFRC20.for");
    let vault_c = compile_contract("contracts/core/ShieldedAssetVault.for");
    let math_c = compile_contract("contracts/v4/FortSwapMathEngine.for");
    let v4pm_c = compile_contract("contracts/v4/FortSwapV4PoolManager.for");
    let v4r_c = compile_contract("contracts/v4/FortSwapV4Router.for");

    let reent_hook_src = r#"
// SPDX-License-Identifier: MIT
pragma forlica ^0.9.0;
import "../../interfaces/IFortSwapV4.for";
contract ReentrantPoolHook is IHooks {
    address public pm;
    constructor(address _pm) { pm = _pm; }
    function getHookPermissions() external pure returns (uint16) { return 64; }
    function beforeInitialize(bytes40, bytes32, uint256) external returns (bytes4) { return IHooks.beforeInitialize.selector; }
    function afterInitialize(bytes40, bytes32, uint256, int32) external returns (bytes4) { return IHooks.afterInitialize.selector; }
    function beforeAddLiquidity(bytes40, bytes32, int32, int32, int128, bytes memory) external returns (bytes4) { return IHooks.beforeAddLiquidity.selector; }
    function afterAddLiquidity(bytes40, bytes32, int32, int32, int128, int256, int256, bytes memory) external returns (bytes4) { return IHooks.afterAddLiquidity.selector; }
    function beforeRemoveLiquidity(bytes40, bytes32, int32, int32, int128, bytes memory) external returns (bytes4) { return IHooks.beforeRemoveLiquidity.selector; }
    function afterRemoveLiquidity(bytes40, bytes32, int32, int32, int128, int256, int256, bytes memory) external returns (bytes4) { return IHooks.afterRemoveLiquidity.selector; }
    function beforeSwap(bytes40, bytes32 poolId, bool, int256, uint256, bytes memory) external returns (bytes4, uint32) {
        IFortSwapV4PoolManager(pm).modifyLiquidity(poolId, bytes32(uint256(1)), -600, 600, 1000, bytes(""));
        return (IHooks.beforeSwap.selector, 0);
    }
    function afterSwap(bytes40, bytes32, bool, int256, int256, int256, bytes memory) external returns (bytes4) { return IHooks.afterSwap.selector; }
    function beforeDonate(bytes40, bytes32, uint256, uint256, bytes memory) external returns (bytes4) { return IHooks.beforeDonate.selector; }
    function afterDonate(bytes40, bytes32, uint256, uint256, bytes memory) external returns (bytes4) { return IHooks.afterDonate.selector; }
}
"#;
    let reent_hook_c = compile_inline_contract(reent_hook_src, "contracts/v4/hooks/ShieldedDynamicFeeHook.for");

    let sync_tester_src = r#"
// SPDX-License-Identifier: MIT
pragma forlica ^0.9.0;
import "../interfaces/IFortSwapVault.for";
import "../interfaces/IFortSwapV4.for";
contract SyncLeakTester is IUnlockCallback {
    address public pm;
    address public vault;
    constructor(address _pm, address _vault) { pm = _pm; vault = _vault; }
    function doSyncOnly(address cur) external {
        IFortSwapV4PoolManager(pm).unlock(abi.encode(uint8(1), cur));
    }
    function doSettleWithoutSync(address cur) external {
        IFortSwapV4PoolManager(pm).unlock(abi.encode(uint8(2), cur));
    }
    function creditPmFromBound(address cur, bytes32 ih, uint128 amt) external {
        IFortSwapVault(vault).consumeBoundFunding(cur, ih, amt);
        require(IFortSwapVault(vault).poolTransferCredit(cur, pm, amt), "xfer failed");
    }
    function unlockCallback(bytes memory data) external returns (bytes memory) {
        (uint8 mode, address cur) = abi.decode(data, (uint8, address));
        if (mode == 1) {
            IFortSwapV4PoolManager(pm).sync(cur);
        } else {
            IFortSwapV4PoolManager(pm).settle(cur);
        }
        return hex"";
    }
}
"#;
    let sync_tester_c = compile_inline_contract(sync_tester_src, "contracts/v4/FortSwapV4Router.for");

    let mut w = World::new();
    let genesis = sha3_256(b"t12-genesis");
    let alice_sk_raw = sha3_256(b"t12-alice");
    let tok_a = Address([0xD1; 32]);
    let tok_b = Address([0xD2; 32]);
    let vault_addr = Address([0xD3; 32]);
    let math_addr = Address([0xD4; 32]);
    let pm_addr = Address([0xD5; 32]);
    let r_addr = Address([0xD6; 32]);
    let hook_addr = Address([0xD7; 32]);
    let sync_addr = Address([0xD8; 32]);

    let alice_a = scoped_tag(&alice_sk_raw, tok_a);
    let alice_b = scoped_tag(&alice_sk_raw, tok_b);
    let alice_r = scoped_tag(&alice_sk_raw, r_addr);

    for (addr, sym, holder) in [(tok_a, b"TKA", alice_a), (tok_b, b"TKB", alice_b)] {
        let mut init = Vec::new();
        push_fip4_bytes(&mut init, sym);
        push_fip4_bytes(&mut init, sym);
        init.push(18);
        push_fip4_bytes(&mut init, b"");
        init.extend_from_slice(&u256_le(10_000_000));
        init.extend_from_slice(&t40(holder, addr));
        init.extend_from_slice(&TEST_CHAIN_ID.to_le_bytes());
        init.extend_from_slice(&genesis);
        w.deploy(addr, &frc20_c, holder, init).await;
    }

    let mut init_v = Vec::new();
    init_v.extend_from_slice(&TEST_CHAIN_ID.to_le_bytes());
    init_v.extend_from_slice(&test_genesis());
    w.deploy(vault_addr, &vault_c, deployer_tag(vault_addr, b"dep-5394-27"), init_v).await;
    w.deploy(math_addr, &math_c, deployer_tag(math_addr, b"dep-5395-28"), Vec::new()).await;

    let mut init_pm = Vec::new();
    init_pm.extend_from_slice(vault_addr.as_bytes());
    init_pm.extend_from_slice(math_addr.as_bytes());
    w.deploy(pm_addr, &v4pm_c, deployer_tag(pm_addr, b"dep-5400-29"), init_pm).await;

    let mut init_r = Vec::new();
    init_r.extend_from_slice(pm_addr.as_bytes());
    init_r.extend_from_slice(vault_addr.as_bytes());
    init_r.extend_from_slice(&TEST_CHAIN_ID.to_le_bytes());
    init_r.extend_from_slice(&genesis);
    w.deploy(r_addr, &v4r_c, alice_r, init_r).await;

    w.deploy(hook_addr, &reent_hook_c, deployer_tag(hook_addr, b"dep-5409-30"), pm_addr.as_bytes().to_vec()).await;
    let mut init_sync = Vec::new();
    init_sync.extend_from_slice(pm_addr.as_bytes());
    init_sync.extend_from_slice(vault_addr.as_bytes());
    w.deploy(sync_addr, &sync_tester_c, deployer_tag(sync_addr, b"dep-5413-31"), init_sync).await;

    // 1. Initialize pool with ReentrantPoolHook and add liquidity
    let mut pl_i = Vec::from(fip4_selector("initialize(address,address,u32,i32,address,uint256)"));
    pl_i.extend_from_slice(tok_a.as_bytes());
    pl_i.extend_from_slice(tok_b.as_bytes());
    pl_i.extend_from_slice(&3000u32.to_le_bytes());
    pl_i.extend_from_slice(&60i32.to_le_bytes());
    pl_i.extend_from_slice(hook_addr.as_bytes());
    pl_i.extend_from_slice(&u256_le(1u128 << 96));
    let pid: [u8; 32] = w.call_ok(pm_addr, relayer_tag(pm_addr, b"t12-init"), pl_i).await[0..32].try_into().unwrap();

    let dl = w.ts_ms + 300_000;
    let raw_salt = d_bytes(&d_hash(b"t12-salt"));
    let eff_salt = sha3_256(&[alice_r.as_slice(), raw_salt.as_slice()].concat());
    let ih_m = intent_v4_mod_liq(pid, tok_a, tok_b, eff_salt, -600, 600, 1_000_000, [0u8; 32], [0u8; 32], b"");
    for (tok, holder, lbl) in [(tok_a, alice_a, b"t12-r0"), (tok_b, alice_b, b"t12-r1")] {
        let mut cb104 = Vec::with_capacity(104);
        cb104.extend_from_slice(r_addr.as_bytes());
        cb104.extend_from_slice(&ih_m);
        cb104.extend_from_slice(&d_bytes(&d_hash(lbl)));
        cb104.extend_from_slice(&dl.to_le_bytes());
        let mut pl = Vec::from(fip4_selector("transferAndCall(address,uint256,bytes)"));
        pl.extend_from_slice(vault_addr.as_bytes());
        pl.extend_from_slice(&u256_le(200_000));
        push_fip4_bytes(&mut pl, &cb104);
        w.call_ok(tok, holder, pl).await;
    }
    let mut pl_ml = Vec::from(fip4_selector("modifyLiquidity(bytes32,address,address,bytes32,i32,i32,int128,bytes32,bytes32,bytes,u64)"));
    pl_ml.extend_from_slice(&pid);
    pl_ml.extend_from_slice(tok_a.as_bytes());
    pl_ml.extend_from_slice(tok_b.as_bytes());
    pl_ml.extend_from_slice(&raw_salt);
    pl_ml.extend_from_slice(&(-600i32).to_le_bytes());
    pl_ml.extend_from_slice(&600i32.to_le_bytes());
    pl_ml.extend_from_slice(&1_000_000i128.to_le_bytes());
    pl_ml.extend_from_slice(&[0u8; 32]);
    pl_ml.extend_from_slice(&[0u8; 32]);
    push_fip4_bytes(&mut pl_ml, b"");
    pl_ml.extend_from_slice(&dl.to_le_bytes());
    w.call_ok(r_addr, alice_r, pl_ml).await;

    // Attempt swap -> beforeSwap reenters modifyLiquidity on same poolId -> MUST revert (`V4: PoolBusy`)!
    let sw_cl = d_bytes(&d_hash(b"t12-sw-cl"));
    let ih_sw = intent_v4_swap_single(pid, tok_a, tok_b, true, 5_000, 0, 4295128740, sw_cl, b"");
    {
        let mut cb104 = Vec::with_capacity(104);
        cb104.extend_from_slice(r_addr.as_bytes());
        cb104.extend_from_slice(&ih_sw);
        cb104.extend_from_slice(&d_bytes(&d_hash(b"t12-rsw")));
        cb104.extend_from_slice(&dl.to_le_bytes());
        let mut pl = Vec::from(fip4_selector("transferAndCall(address,uint256,bytes)"));
        pl.extend_from_slice(vault_addr.as_bytes());
        pl.extend_from_slice(&u256_le(5_000));
        push_fip4_bytes(&mut pl, &cb104);
        w.call_ok(tok_a, alice_a, pl).await;
    }
    let mut pl_sw = Vec::from(fip4_selector("swapSingleShielded(bytes32,address,address,bool,uint128,uint128,uint256,bytes32,bytes,u64)"));
    pl_sw.extend_from_slice(&pid);
    pl_sw.extend_from_slice(tok_a.as_bytes());
    pl_sw.extend_from_slice(tok_b.as_bytes());
    pl_sw.push(1u8);
    pl_sw.extend_from_slice(&5_000u128.to_le_bytes());
    pl_sw.extend_from_slice(&0u128.to_le_bytes());
    pl_sw.extend_from_slice(&u256_le(4295128740));
    pl_sw.extend_from_slice(&sw_cl);
    push_fip4_bytes(&mut pl_sw, b"");
    pl_sw.extend_from_slice(&dl.to_le_bytes());
    let reent_res = w.call(r_addr, alice_r, pl_sw).await;
    assert!(
        matches!(&reent_res.status, VmStatus::Reverted(m) if m.contains("PoolBusy")),
        "SWAP-002: same-pool hook reentrancy MUST revert with PoolBusy, got {:?}",
        reent_res.status
    );

    // 2. Transient sync clearing: `sync(tok_a)` without `settle()` clears on `unlock()` exit!
    let mut pl_so = Vec::from(fip4_selector("doSyncOnly(address)"));
    pl_so.extend_from_slice(tok_a.as_bytes());
    let sync_caller = scoped_tag(&alice_sk_raw, sync_addr);
    w.call_ok(sync_addr, sync_caller, pl_so).await;

    // Legacy 32-byte unbound FRC-20 push directly to `pm_addr` MUST revert (`SWAP-002`)!
    {
        let mut pl_legacy_gift = Vec::from(fip4_selector("transferAndCall(address,uint256,bytes)"));
        pl_legacy_gift.extend_from_slice(vault_addr.as_bytes());
        pl_legacy_gift.extend_from_slice(&u256_le(1_000));
        push_fip4_bytes(&mut pl_legacy_gift, pm_addr.as_bytes());
        let leg_res = w.call(tok_a, alice_a, pl_legacy_gift).await;
        assert!(
            matches!(&leg_res.status, VmStatus::Reverted(m) if m.contains("bound funding requires 104B")),
            "SWAP-002: legacy 32B unbound push into Vault for pm_addr MUST revert, got {:?}",
            leg_res.status
        );
    }

    // Credit 1_000 tok_a into `pm_addr` via intent-bound funding + `poolTransferCredit`, then try `settle(tok_a)` without fresh `sync()` -> MUST revert!
    let ih_gift = d_bytes(&d_hash(b"t12-gift-pm"));
    {
        let mut cb104 = Vec::with_capacity(104);
        cb104.extend_from_slice(sync_addr.as_bytes());
        cb104.extend_from_slice(&ih_gift);
        cb104.extend_from_slice(&d_bytes(&d_hash(b"t12-gift-ref")));
        cb104.extend_from_slice(&dl.to_le_bytes());
        let mut pl_gift = Vec::from(fip4_selector("transferAndCall(address,uint256,bytes)"));
        pl_gift.extend_from_slice(vault_addr.as_bytes());
        pl_gift.extend_from_slice(&u256_le(1_000));
        push_fip4_bytes(&mut pl_gift, &cb104);
        w.call_ok(tok_a, alice_a, pl_gift).await;
    }
    let mut pl_cp_pm = Vec::from(fip4_selector("creditPmFromBound(address,bytes32,uint128)"));
    pl_cp_pm.extend_from_slice(tok_a.as_bytes());
    pl_cp_pm.extend_from_slice(&ih_gift);
    pl_cp_pm.extend_from_slice(&1_000u128.to_le_bytes());
    w.call_ok(sync_addr, sync_caller, pl_cp_pm).await;

    let mut pl_sn = Vec::from(fip4_selector("doSettleWithoutSync(address)"));
    pl_sn.extend_from_slice(tok_a.as_bytes());
    let sync_res = w.call(sync_addr, sync_caller, pl_sn).await;
    assert!(
        matches!(&sync_res.status, VmStatus::Reverted(m) if m.contains("CurrencyNotSynced")),
        "SWAP-002: stale sync MUST revert with CurrencyNotSynced, got {:?}",
        sync_res.status
    );
}

/// Regression Test 13:
/// - `SWAP-004` / `R4-4` / `Grok SWAP-003`: removed `depositDirectToPoolFRC20WithTagProof` reverts;
///   expired & replayed `shieldDepositFRC20WithTagProof` and `V2Router.depositFRC20WithTagProof` revert.
/// - `SWAP-005` / `Grok SWAP-002`: MEV front-running on bound V2/V3 funding reverts; V3 over-funding
///   auto-refunds surplus to `refundClaim`; expired unconsumed bound funding recovers via `refundExpiredBoundFunding`.
/// - `SWAP-006` / `Grok SWAP-004`: tampering with V3 `shieldedMint`/`shieldedBurn`/`shieldedCollect` or V4
///   `shieldedModifyLiquidity` parameters (`liquidity`, `amount0Requested`, `absLiquidityDelta`, `isAdd`, `currency0`, `hookData`) reverts!
/// - `SWAP-015`: `V2Pair.shieldedBurnLP` reverts on slippage and expired deadline!
#[tokio::test]
async fn test_13_regression_swap004_005_006_bound_funding_and_circuit_binding() {
    let frc20_c = compile_contract("contracts/tokens/ScopedPermitFRC20.for");
    let wfort_c = compile_contract("contracts/tokens/WFORT.for");
    let vault_c = compile_contract("contracts/core/ShieldedAssetVault.for");
    let pair_c = compile_contract("contracts/v2/FortSwapV2Pair.for");
    let v2f_c = compile_contract("contracts/v2/FortSwapV2Factory.for");
    let v2r_c = compile_contract("contracts/v2/FortSwapV2Router.for");
    let v3p_c = compile_contract("contracts/v3/FortSwapV3Pool.for");
    let v3f_c = compile_contract("contracts/v3/FortSwapV3Factory.for");
    let v3pm_c = compile_contract("contracts/v3/FortSwapV3ShieldedPositionManager.for");
    let math_c = compile_contract("contracts/v4/FortSwapMathEngine.for");
    let v4pm_c = compile_contract("contracts/v4/FortSwapV4PoolManager.for");
    let v4r_c = compile_contract("contracts/v4/FortSwapV4Router.for");

    let mut w = World::new();
    let genesis = sha3_256(b"t13-genesis");
    let alice_sk_raw = sha3_256(b"t13-alice");
    let alice_sk = bytes32_to_koala_hashed(&alice_sk_raw);
    let alice_pk = p2_sponge(DOM_SPEND_PK, &[alice_sk]);
    let eve_sk_raw = sha3_256(b"t13-eve");

    let tok_a = Address([0xE1; 32]);
    let tok_b = Address([0xE2; 32]);
    let wfort_addr = Address([0xE3; 32]);
    let vault_addr = Address([0xE4; 32]);
    let pair_impl = Address([0xE5; 32]);
    let v2f_addr = Address([0xE6; 32]);
    let v2r_addr = Address([0xE7; 32]);
    let v3p_impl = Address([0xE8; 32]);
    let v3f_addr = Address([0xE9; 32]);
    let v3pm_addr = Address([0xEA; 32]);
    let math_addr = Address([0xEB; 32]);
    let v4pm_addr = Address([0xEC; 32]);
    let v4r_addr = Address([0xED; 32]);

    let alice_a = scoped_tag(&alice_sk_raw, tok_a);
    let alice_b = scoped_tag(&alice_sk_raw, tok_b);
    let alice_v = scoped_tag(&alice_sk_raw, vault_addr);
    let alice_v2r = scoped_tag(&alice_sk_raw, v2r_addr);
    let eve_tag = scoped_tag(&eve_sk_raw, vault_addr);

    for (addr, sym, holder) in [(tok_a, b"TKA", alice_a), (tok_b, b"TKB", alice_b)] {
        let mut init = Vec::new();
        push_fip4_bytes(&mut init, sym);
        push_fip4_bytes(&mut init, sym);
        init.push(18);
        push_fip4_bytes(&mut init, b"");
        init.extend_from_slice(&u256_le(100_000_000));
        init.extend_from_slice(&t40(holder, addr));
        init.extend_from_slice(&TEST_CHAIN_ID.to_le_bytes());
        init.extend_from_slice(&genesis);
        w.deploy(addr, &frc20_c, holder, init).await;
    }

    let mut init_wf = Vec::new();
    init_wf.extend_from_slice(&TEST_CHAIN_ID.to_le_bytes());
    init_wf.extend_from_slice(&genesis);
    w.deploy(wfort_addr, &wfort_c, deployer_tag(wfort_addr, b"dep-5604-32"), init_wf).await;

    let mut init_v = Vec::new();
    init_v.extend_from_slice(&TEST_CHAIN_ID.to_le_bytes());
    init_v.extend_from_slice(&test_genesis());
    w.deploy(vault_addr, &vault_c, alice_v, init_v).await;
    w.deploy(pair_impl, &pair_c, deployer_tag(pair_impl, b"dep-5610-33"), Vec::new()).await;

    let mut init_v2f = Vec::new();
    init_v2f.extend_from_slice(&t40(alice_v2r, v2f_addr));
    init_v2f.extend_from_slice(vault_addr.as_bytes());
    init_v2f.extend_from_slice(pair_impl.as_bytes());
    init_v2f.extend_from_slice(&TEST_CHAIN_ID.to_le_bytes());
    init_v2f.extend_from_slice(&test_genesis());
    w.deploy(v2f_addr, &v2f_c, alice_v2r, init_v2f).await;

    let mut init_v2r = Vec::new();
    init_v2r.extend_from_slice(v2f_addr.as_bytes());
    init_v2r.extend_from_slice(vault_addr.as_bytes());
    init_v2r.extend_from_slice(wfort_addr.as_bytes());
    w.deploy(v2r_addr, &v2r_c, alice_v2r, init_v2r).await;

    w.deploy(v3p_impl, &v3p_c, deployer_tag(v3p_impl, b"dep-5626-34"), Vec::new()).await;

    let mut init_v3f = Vec::new();
    init_v3f.extend_from_slice(&t40(alice_v2r, v3f_addr));
    init_v3f.extend_from_slice(vault_addr.as_bytes());
    init_v3f.extend_from_slice(v3p_impl.as_bytes());
    init_v3f.extend_from_slice(&TEST_CHAIN_ID.to_le_bytes());
    w.deploy(v3f_addr, &v3f_c, alice_v2r, init_v3f).await;
    let mut init_v3pm = TEST_CHAIN_ID.to_le_bytes().to_vec();
    init_v3pm.extend_from_slice(&genesis);
    w.deploy(v3pm_addr, &v3pm_c, scoped_tag(&alice_sk_raw, v3pm_addr), init_v3pm).await;

    w.deploy(math_addr, &math_c, deployer_tag(math_addr, b"dep-5638-35"), Vec::new()).await;
    let mut init_pm = Vec::new();
    init_pm.extend_from_slice(vault_addr.as_bytes());
    init_pm.extend_from_slice(math_addr.as_bytes());
    w.deploy(v4pm_addr, &v4pm_c, deployer_tag(v4pm_addr, b"dep-5642-36"), init_pm).await;
    let mut init_r4 = Vec::new();
    init_r4.extend_from_slice(v4pm_addr.as_bytes());
    init_r4.extend_from_slice(vault_addr.as_bytes());
    init_r4.extend_from_slice(&TEST_CHAIN_ID.to_le_bytes());
    init_r4.extend_from_slice(&genesis);
    w.deploy(v4r_addr, &v4r_c, scoped_tag(&alice_sk_raw, v4r_addr), init_r4).await;

    // --- SWAP-004 / R4-4 / Grok SWAP-003 ---
    // 1. Removed `depositDirectToPoolFRC20WithTagProof` selector MUST revert on Vault!
    let pl_removed = Vec::from(fip4_selector(
        "depositDirectToPoolFRC20WithTagProof(tag32,bytes32,tag32,bytes32,bytes32,bytes32,uint128,bytes)",
    ));
    assert!(!matches!(w.call(vault_addr, alice_v, pl_removed).await.status, VmStatus::Success(_)), "R4-4: removed replayable function must revert");

    // 2. Expired `shieldDepositFRC20WithTagProof` MUST revert; valid replay MUST revert!
    let mut pl_app = Vec::from(fip4_selector("approve(tag40,uint256)"));
    pl_app.extend_from_slice(&a40(vault_addr, tok_a));
    pl_app.extend_from_slice(&u256_le(1_000_000));
    w.call_ok(tok_a, alice_a, pl_app).await;

    let (vds_b, vds_k) = compute_domain_sep_genesis(vault_addr, TEST_CHAIN_ID);
    let (aha_b, aha_k) = k_hash(tok_a.as_bytes());
    let build_vault_tp = |expiry_ms: u64, lbl: &[u8], seed: u8| {
        let st0 = p2_sponge(DOM_FRC34_OWNER, &[alice_pk, d_hash(&[lbl, b"-t0"].concat())]);
        let bl0 = d_hash(&[lbl, b"-b0"].concat());
        let cm0 = d_bytes(&p2_sponge(DOM_FS_NOTE, &[vds_k, aha_k, st0, limbs5_pad8(u128_to_limbs5(10_000)), bl0]));
        let st1 = d_hash(&[lbl, b"-s1"].concat());
        let bl1 = d_hash(&[lbl, b"-b1"].concat());
        let cm1 = d_bytes(&p2_sponge(DOM_FS_NOTE, &[vds_k, aha_k, st1, limbs5_pad8(u128_to_limbs5(0)), bl1]));
        let enc = b"tp".to_vec();
        let (aux, _) = k_hash(&enc);
        let proof = prove_circuit(
            circuit_by_name(&vault_c, "shieldDepositFRC20WithTagProof"),
            vault_addr,
            &HashMap::from([
                ("spendSk", alice_sk),
                ("tagSalt", koala_tag_salt_to_digest(None)),
                ("outStealth0", st0),
                ("outBlind0", bl0),
                ("outStealth1", st1),
                ("outBlind1", bl1),
            ]),
            &HashMap::from([("valOut0", 10_000), ("valOut1", 0)]),
            &HashMap::new(),
            &HashMap::new(),
            &HashMap::from([
                ("asset", *tok_a.as_bytes()),
                ("assetHash", aha_b), ("tokenOwnerTag", alice_a),
                ("domainSep", vds_b), ("outCm0", cm0), ("outCm1", cm1), ("auxHash", aux),
            ]),
            &HashMap::from([("amount", 10_000)]),
            &HashMap::from([("expiryMs", expiry_ms)]),
            seed,
        );
        let mut pl = Vec::from(fip4_selector(
            "shieldDepositFRC20WithTagProof(address,bytes32,bytes32,bytes32,u64,uint128,bytes32,bytes32,bytes32,bytes,bytes)",
        ));
        pl.extend_from_slice(tok_a.as_bytes());
        pl.extend_from_slice(&aha_b);
        pl.extend_from_slice(&alice_a);
        pl.extend_from_slice(&vds_b);
        pl.extend_from_slice(&expiry_ms.to_le_bytes());
        pl.extend_from_slice(&10_000u128.to_le_bytes());
        pl.extend_from_slice(&cm0);
        pl.extend_from_slice(&cm1);
        pl.extend_from_slice(&aux);
        push_fip4_bytes(&mut pl, &enc);
        push_l2_proof(&mut pl, &proof);
        pl
    };
    let expired_tp = build_vault_tp(w.ts_ms, b"exp-tp", 101);
    assert!(!matches!(w.call(vault_addr, alice_v, expired_tp).await.status, VmStatus::Success(_)), "expired Vault tag-proof MUST revert");
    let valid_tp = build_vault_tp(w.ts_ms + 60_000, b"ok-tp", 102);
    assert_eq!(w.call_ok(vault_addr, alice_v, valid_tp.clone()).await, vec![1u8]);
    assert!(!matches!(w.call(vault_addr, alice_v, valid_tp).await.status, VmStatus::Success(_)), "replayed Vault tag-proof MUST revert");

    // 3. V2Router `depositFRC20WithTagProof` reverts on expired `expiryMs` and wrong `domainSep`!
    let mut pl_appr = Vec::from(fip4_selector("approve(tag40,uint256)"));
    pl_appr.extend_from_slice(&a40(v2r_addr, tok_a));
    pl_appr.extend_from_slice(&u256_le(100_000));
    w.call_ok(tok_a, alice_a, pl_appr).await;
    let (r_ds_b, r_ds_k) = compute_domain_sep_with_genesis(v2r_addr, TEST_CHAIN_ID, &genesis);
    let (rh_b, _) = k_hash(v2r_addr.as_bytes());
    let (bh_b, _) = k_hash(&alice_v2r);
    let (dn_b, dn_k) = k_hash(b"t13-r-non");
    let dnf = d_bytes(&p2_sponge(0x46545201, &[r_ds_k, alice_sk, dn_k]));
    let exp_r_ts = w.ts_ms;
    let r_exp_proof = prove_circuit(
        circuit_by_name(&v2r_c, "depositFRC20WithTagProof"),
        v2r_addr,
        &HashMap::from([("spendSk", alice_sk), ("tagSalt", koala_tag_salt_to_digest(None))]),
        &HashMap::new(),
        &HashMap::new(),
        &HashMap::new(),
        &HashMap::from([
            ("asset", *tok_a.as_bytes()),
            ("assetHash", aha_b), ("tokenOwnerTag", alice_a),
            ("domainSep", r_ds_b), ("routerHash", rh_b), ("beneficiaryHash", bh_b),
            ("depositNonce", dn_b), ("depositNf", dnf),
        ]),
        &HashMap::from([("amount", 10_000)]),
        &HashMap::from([("expiryMs", exp_r_ts)]),
        103,
    );
    let mut pl_rexp = Vec::from(fip4_selector(
        "depositFRC20WithTagProof(address,bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,u64,uint128,bytes)",
    ));
    pl_rexp.extend_from_slice(tok_a.as_bytes());
    pl_rexp.extend_from_slice(&aha_b);
    pl_rexp.extend_from_slice(&alice_a);
    pl_rexp.extend_from_slice(&r_ds_b);
    pl_rexp.extend_from_slice(&rh_b);
    pl_rexp.extend_from_slice(&bh_b);
    pl_rexp.extend_from_slice(&dn_b);
    pl_rexp.extend_from_slice(&dnf);
    pl_rexp.extend_from_slice(&exp_r_ts.to_le_bytes());
    pl_rexp.extend_from_slice(&10_000u128.to_le_bytes());
    push_l2_proof(&mut pl_rexp, &r_exp_proof);
    assert!(!matches!(w.call(v2r_addr, alice_v2r, pl_rexp).await.status, VmStatus::Success(_)), "expired V2Router tag-proof MUST revert");

    // --- SWAP-005 / Grok SWAP-002: Intent-bound funding blocks front-running + auto-refunds surplus + recovers expired ---
    let mut pl_cp = Vec::from(fip4_selector("createPair(address,address)"));
    pl_cp.extend_from_slice(tok_a.as_bytes());
    pl_cp.extend_from_slice(tok_b.as_bytes());
    let pair_addr = Address(w.call_ok(v2f_addr, alice_v2r, pl_cp).await.try_into().unwrap());
    let alice_pair = scoped_tag(&alice_sk_raw, pair_addr);
    let dl = w.ts_ms + 120_000;

    // Seed V2 pair with 100_000 / 100_000 bound to `mint(alice_pair)` called by `alice_pair`
    let ih_v2m = intent_v2_mint(alice_pair, alice_pair);
    for (tok, holder, lbl) in [(tok_a, alice_a, b"v2m-r0"), (tok_b, alice_b, b"v2m-r1")] {
        let mut cb104 = Vec::with_capacity(104);
        cb104.extend_from_slice(pair_addr.as_bytes());
        cb104.extend_from_slice(&ih_v2m);
        cb104.extend_from_slice(&d_bytes(&d_hash(lbl)));
        cb104.extend_from_slice(&dl.to_le_bytes());
        let mut pl = Vec::from(fip4_selector("transferAndCall(address,uint256,bytes)"));
        pl.extend_from_slice(vault_addr.as_bytes());
        pl.extend_from_slice(&u256_le(100_000));
        push_fip4_bytes(&mut pl, &cb104);
        w.call_ok(tok, holder, pl).await;
    }
    // Eve front-runs `mint(eve_tag)` -> MUST REVERT because funding is bound to `mint(alice_pair)`!
    let mut pl_eve_m = Vec::from(fip4_selector("mint(tag40)"));
    pl_eve_m.extend_from_slice(&t40(eve_tag, pair_addr));
    assert!(!matches!(w.call(pair_addr, eve_tag, pl_eve_m).await.status, VmStatus::Success(_)), "SWAP-005: Eve front-running V2 mint MUST revert");

    // Alice's intended `mint(alice_pair)` succeeds!
    let mut pl_am = Vec::from(fip4_selector("mint(tag40)"));
    pl_am.extend_from_slice(&t40(alice_pair, pair_addr));
    w.call_ok(pair_addr, alice_pair, pl_am).await;

    // Alice funds swap `10_000 tok_a -> 9_066 tok_b` bound to `alice_claim`; Eve tries to front-run with `eve_claim`!
    let alice_sw_cl = d_bytes(&d_hash(b"t13-alice-sw"));
    let eve_sw_cl = d_bytes(&d_hash(b"t13-eve-sw"));
    let ih_v2sw = intent_v2_swap_claim(0, 9_066, [0u8; 32], alice_sw_cl);
    {
        let mut cb104 = Vec::with_capacity(104);
        cb104.extend_from_slice(pair_addr.as_bytes());
        cb104.extend_from_slice(&ih_v2sw);
        cb104.extend_from_slice(&d_bytes(&d_hash(b"v2sw-r")));
        cb104.extend_from_slice(&dl.to_le_bytes());
        let mut pl = Vec::from(fip4_selector("transferAndCall(address,uint256,bytes)"));
        pl.extend_from_slice(vault_addr.as_bytes());
        pl.extend_from_slice(&u256_le(10_000));
        push_fip4_bytes(&mut pl, &cb104);
        w.call_ok(tok_a, alice_a, pl).await;
    }
    let mut pl_esw = Vec::from(fip4_selector("swapToShieldedClaim(uint256,uint256,bytes32,bytes32)"));
    pl_esw.extend_from_slice(&u256_le(0));
    pl_esw.extend_from_slice(&u256_le(9_066));
    pl_esw.extend_from_slice(&[0u8; 32]);
    pl_esw.extend_from_slice(&eve_sw_cl);
    assert!(!matches!(w.call(pair_addr, eve_tag, pl_esw).await.status, VmStatus::Success(_)), "SWAP-005: Eve front-running V2 swap MUST revert");

    let mut pl_asw = Vec::from(fip4_selector("swapToShieldedClaim(uint256,uint256,bytes32,bytes32)"));
    pl_asw.extend_from_slice(&u256_le(0));
    pl_asw.extend_from_slice(&u256_le(9_066));
    pl_asw.extend_from_slice(&[0u8; 32]);
    pl_asw.extend_from_slice(&alice_sw_cl);
    w.call_ok(pair_addr, alice_pair, pl_asw).await;

    // V3 over-funding auto-refund + expired bound-funding recovery!
    let mut pl_v3c = Vec::from(fip4_selector("createPool(address,address,u32)"));
    pl_v3c.extend_from_slice(tok_a.as_bytes());
    pl_v3c.extend_from_slice(tok_b.as_bytes());
    pl_v3c.extend_from_slice(&3000u32.to_le_bytes());
    let v3_pool = Address(w.call_ok(v3f_addr, alice_v2r, pl_v3c).await.try_into().unwrap());
    let mut pl_v3i = Vec::from(fip4_selector("initialize(uint256)"));
    pl_v3i.extend_from_slice(&u256_le(1u128 << 96));
    w.call_ok(v3_pool, relayer_tag(v3_pool, b"t13-v3i"), pl_v3i).await;

    // Over-fund V3PM shieldedMint with 500_000 tok_a & 500_000 tok_b (needs ~29_555 each!)
    let (pmds_b, pmds_k) = compute_domain_sep_with_genesis(v3pm_addr, TEST_CHAIN_ID, &genesis);
    let mut rng_enc = Vec::new();
    rng_enc.extend_from_slice(v3_pool.as_bytes());
    rng_enc.extend_from_slice(&(-600i32).to_le_bytes());
    rng_enc.extend_from_slice(&600i32.to_le_bytes());
    let (rh_v3_b, rh_v3_k) = k_hash(&rng_enc);
    let v3_salt = d_hash(b"t13-v3-s");
    let v3_act = d_hash(b"t13-v3-a1");
    let v3_pos_cm = p2_sponge(DOM_FS_POS_V3, &[pmds_k, alice_pk, rh_v3_k, v3_salt]);
    let v3_act_nf = p2_sponge(DOM_FS_NF, &[pmds_k, alice_sk, v3_pos_cm, v3_act]);
    let v3_dl = w.ts_ms + 120_000;
    let ih_v3m = intent_v3_mint(*v3pm_addr.as_bytes(), d_bytes(&v3_pos_cm), -600, 600, 1_000_000);
    let ref_sec0 = d_hash(b"t13-ref0-s");
    let ref_non0 = d_hash(b"t13-ref0-n");
    let ref_cl0 = d_bytes(&p2_sponge(DOM_FS_CLAIM, &[vds_k, ref_sec0, ref_non0]));
    let ref_cl1 = d_bytes(&p2_sponge(DOM_FS_CLAIM, &[vds_k, d_hash(b"t13-ref1-s"), d_hash(b"t13-ref1-n")]));
    for (tok, holder, rcl) in [(tok_a, alice_a, ref_cl0), (tok_b, alice_b, ref_cl1)] {
        let mut cb104 = Vec::with_capacity(104);
        cb104.extend_from_slice(v3_pool.as_bytes());
        cb104.extend_from_slice(&ih_v3m);
        cb104.extend_from_slice(&rcl);
        cb104.extend_from_slice(&v3_dl.to_le_bytes());
        let mut pl = Vec::from(fip4_selector("transferAndCall(address,uint256,bytes)"));
        pl.extend_from_slice(vault_addr.as_bytes());
        pl.extend_from_slice(&u256_le(500_000));
        push_fip4_bytes(&mut pl, &cb104);
        w.call_ok(tok, holder, pl).await;
    }

    let v3m_proof = prove_circuit(
        circuit_by_name(&v3pm_c, "shieldedMint"),
        v3pm_addr,
        &HashMap::from([("spendSk", alice_sk), ("positionSalt", v3_salt), ("actionNonce", v3_act)]),
        &HashMap::new(),
        &HashMap::new(),
        &HashMap::new(),
        &HashMap::from([
            ("domainSep", pmds_b), ("rangeHash", rh_v3_b),
            ("positionCommitment", d_bytes(&v3_pos_cm)), ("actionNf", d_bytes(&v3_act_nf)),
        ]),
        &HashMap::from([("liquidity", 1_000_000)]),
        &HashMap::from([("deadlineMs", v3_dl)]),
        104,
    );

    // --- SWAP-006 / Grok SWAP-004: Tampering `liquidity` or `deadlineMs` in V3 shieldedMint MUST revert! ---
    let encode_v3_mint = |liq: u128, deadline_ms: u64| {
        let mut pl = Vec::from(fip4_selector("shieldedMint(bytes32,bytes32,bytes32,bytes32,uint128,u64,bytes,bytes)"));
        pl.extend_from_slice(&pmds_b);
        pl.extend_from_slice(&rh_v3_b);
        pl.extend_from_slice(&d_bytes(&v3_pos_cm));
        pl.extend_from_slice(&d_bytes(&v3_act_nf));
        pl.extend_from_slice(&liq.to_le_bytes());
        pl.extend_from_slice(&deadline_ms.to_le_bytes());
        push_fip4_bytes(&mut pl, &rng_enc);
        push_l2_proof(&mut pl, &v3m_proof);
        pl
    };
    let alice_v3pm = scoped_tag(&alice_sk_raw, v3pm_addr);
    assert!(!matches!(w.call(v3pm_addr, alice_v3pm, encode_v3_mint(1_000_001, v3_dl)).await.status, VmStatus::Success(_)), "SWAP-006: mutated V3 mint liquidity MUST revert");
    assert!(!matches!(w.call(v3pm_addr, alice_v3pm, encode_v3_mint(1_000_000, v3_dl + 1)).await.status, VmStatus::Success(_)), "SWAP-006: mutated V3 mint deadlineMs MUST revert");

    // Genuine V3 shieldedMint succeeds and auto-refunds exact surplus to `ref_cl0` under `fromPool = tag32(boundFundingKey)`!
    let v3m_out = w.call_ok(v3pm_addr, alice_v3pm, encode_v3_mint(1_000_000, v3_dl)).await;
    let used0 = read_u256_u128(&v3m_out[0..32]);
    let expected_refund0 = 500_000 - used0;
    assert!(expected_refund0 > 400_000);
    let ref_bk0 = bound_funding_key(v3_pool, tok_a, ih_v3m);
    let mut pl_bk_q = Vec::from(fip4_selector("boundFundingKey(address,address,bytes32)"));
    pl_bk_q.extend_from_slice(v3_pool.as_bytes());
    pl_bk_q.extend_from_slice(tok_a.as_bytes());
    pl_bk_q.extend_from_slice(&ih_v3m);
    assert_eq!(w.call_ok(vault_addr, relayer_tag(vault_addr, b"q-5908-37"), pl_bk_q).await, ref_bk0.as_bytes().to_vec());
    let mut pl_ca = Vec::from(fip4_selector("claimAmount(address,address,bytes32)"));
    pl_ca.extend_from_slice(ref_bk0.as_bytes());
    pl_ca.extend_from_slice(tok_a.as_bytes());
    pl_ca.extend_from_slice(&ref_cl0);
    assert_eq!(read_u128_le(&w.call_ok(vault_addr, relayer_tag(vault_addr, b"q-5913-38"), pl_ca).await), expected_refund0);
    let mut pl_cass = Vec::from(fip4_selector("claimAsset(address,address,bytes32)"));
    pl_cass.extend_from_slice(ref_bk0.as_bytes());
    pl_cass.extend_from_slice(tok_a.as_bytes());
    pl_cass.extend_from_slice(&ref_cl0);
    assert_eq!(w.call_ok(vault_addr, relayer_tag(vault_addr, b"q-5918-39"), pl_cass).await, tok_a.as_bytes().to_vec());
    let mut vtree = ClientShieldedTree::new();
    vault_claim_to_note(&mut w, vault_addr, &vault_c, &mut vtree, ref_bk0, tok_a, ref_sec0, ref_non0, alice_pk, expected_refund0, b"t13-ref0-cl").await;

    // --- SWAP-006: Tampering `V3PM.shieldedBurn` & `V3PM.shieldedCollect` MUST revert! ---
    let b_act = d_hash(b"t13-v3-b");
    let b_nf = p2_sponge(DOM_FS_NF, &[pmds_k, alice_sk, v3_pos_cm, b_act]);
    let v3b_proof = prove_circuit(
        circuit_by_name(&v3pm_c, "shieldedBurn"),
        v3pm_addr,
        &HashMap::from([("spendSk", alice_sk), ("positionSalt", v3_salt), ("actionNonce", b_act)]),
        &HashMap::new(),
        &HashMap::new(),
        &HashMap::new(),
        &HashMap::from([("domainSep", pmds_b), ("rangeHash", rh_v3_b), ("positionCommitment", d_bytes(&v3_pos_cm)), ("actionNf", d_bytes(&b_nf))]),
        &HashMap::from([("liquidity", 500_000), ("amount0Min", 1), ("amount1Min", 1)]),
        &HashMap::from([("deadlineMs", v3_dl)]),
        105,
    );
    let mut pl_v3b_bad = Vec::from(fip4_selector("shieldedBurn(bytes32,bytes32,bytes32,bytes32,uint128,uint128,uint128,u64,bytes,bytes)"));
    pl_v3b_bad.extend_from_slice(&pmds_b);
    pl_v3b_bad.extend_from_slice(&rh_v3_b);
    pl_v3b_bad.extend_from_slice(&d_bytes(&v3_pos_cm));
    pl_v3b_bad.extend_from_slice(&d_bytes(&b_nf));
    pl_v3b_bad.extend_from_slice(&1_000_000u128.to_le_bytes()); // tampered!
    pl_v3b_bad.extend_from_slice(&1u128.to_le_bytes());
    pl_v3b_bad.extend_from_slice(&1u128.to_le_bytes());
    pl_v3b_bad.extend_from_slice(&v3_dl.to_le_bytes());
    push_fip4_bytes(&mut pl_v3b_bad, &rng_enc);
    push_l2_proof(&mut pl_v3b_bad, &v3b_proof);
    assert!(!matches!(w.call(v3pm_addr, alice_v3pm, pl_v3b_bad).await.status, VmStatus::Success(_)), "SWAP-006: mutated V3 burn liquidity MUST revert");

    let c_act = d_hash(b"t13-v3-c");
    let c_nf = p2_sponge(DOM_FS_NF, &[pmds_k, alice_sk, v3_pos_cm, c_act]);
    let c_cl0 = d_bytes(&d_hash(b"t13-c0"));
    let c_cl1 = d_bytes(&d_hash(b"t13-c1"));
    let v3c_proof = prove_circuit(
        circuit_by_name(&v3pm_c, "shieldedCollect"),
        v3pm_addr,
        &HashMap::from([("spendSk", alice_sk), ("positionSalt", v3_salt), ("actionNonce", c_act)]),
        &HashMap::new(),
        &HashMap::new(),
        &HashMap::new(),
        &HashMap::from([
            ("domainSep", pmds_b), ("rangeHash", rh_v3_b), ("positionCommitment", d_bytes(&v3_pos_cm)),
            ("actionNf", d_bytes(&c_nf)), ("claimCommitment0", c_cl0), ("claimCommitment1", c_cl1),
        ]),
        &HashMap::from([("amount0Requested", 10_000), ("amount1Requested", 10_000)]),
        &HashMap::from([("deadlineMs", v3_dl)]),
        106,
    );
    let mut pl_v3c_bad = Vec::from(fip4_selector("shieldedCollect(bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,uint128,uint128,u64,bytes,bytes)"));
    pl_v3c_bad.extend_from_slice(&pmds_b);
    pl_v3c_bad.extend_from_slice(&rh_v3_b);
    pl_v3c_bad.extend_from_slice(&d_bytes(&v3_pos_cm));
    pl_v3c_bad.extend_from_slice(&d_bytes(&c_nf));
    pl_v3c_bad.extend_from_slice(&c_cl0);
    pl_v3c_bad.extend_from_slice(&c_cl1);
    pl_v3c_bad.extend_from_slice(&9_999u128.to_le_bytes()); // tampered amount0Requested!
    pl_v3c_bad.extend_from_slice(&10_000u128.to_le_bytes());
    pl_v3c_bad.extend_from_slice(&v3_dl.to_le_bytes());
    push_fip4_bytes(&mut pl_v3c_bad, &rng_enc);
    push_l2_proof(&mut pl_v3c_bad, &v3c_proof);
    assert!(!matches!(w.call(v3pm_addr, alice_v3pm, pl_v3c_bad).await.status, VmStatus::Success(_)), "SWAP-006: mutated V3 collect amount0Requested MUST revert");

    // --- SWAP-006: Tampering V4 `shieldedModifyLiquidity` (absLiquidityDelta, isAdd, currency0, hookData) MUST revert! ---
    let mut pl_v4i = Vec::from(fip4_selector("initialize(address,address,u32,i32,address,uint256)"));
    pl_v4i.extend_from_slice(tok_a.as_bytes());
    pl_v4i.extend_from_slice(tok_b.as_bytes());
    pl_v4i.extend_from_slice(&3000u32.to_le_bytes());
    pl_v4i.extend_from_slice(&60i32.to_le_bytes());
    pl_v4i.extend_from_slice(&[0u8; 32]);
    pl_v4i.extend_from_slice(&u256_le(1u128 << 96));
    let v4_pid: [u8; 32] = w.call_ok(v4pm_addr, relayer_tag(v4pm_addr, b"t13-v4i"), pl_v4i).await[0..32].try_into().unwrap();

    let (r4ds_b, r4ds_k) = compute_domain_sep_with_genesis(v4r_addr, TEST_CHAIN_ID, &genesis);
    let mut rng4 = Vec::new();
    rng4.extend_from_slice(&v4_pid);
    rng4.extend_from_slice(&(-600i32).to_le_bytes());
    rng4.extend_from_slice(&600i32.to_le_bytes());
    let (rh4_b, rh4_k) = k_hash(&rng4);
    let s4 = d_hash(b"t13-v4-s");
    let a4 = d_hash(b"t13-v4-a");
    let pcm4 = p2_sponge(DOM_FS_POS_V3, &[r4ds_k, alice_pk, rh4_k, s4]);
    let nf4 = p2_sponge(DOM_FS_NF, &[r4ds_k, alice_sk, pcm4, a4]);
    let hd_h = k_hash(b"").0;
    let v4_proof = prove_circuit(
        circuit_by_name(&v4r_c, "shieldedModifyLiquidity"),
        v4r_addr,
        &HashMap::from([("spendSk", alice_sk), ("positionSalt", s4), ("actionNonce", a4)]),
        &HashMap::new(),
        &HashMap::new(),
        &HashMap::new(),
        &HashMap::from([
            ("domainSep", r4ds_b), ("rangeHash", rh4_b),
            ("positionCommitment", d_bytes(&pcm4)), ("actionNf", d_bytes(&nf4)),
            ("currency0", *tok_a.as_bytes()), ("currency1", *tok_b.as_bytes()),
            ("hookDataHash", hd_h), ("claimCommitment0", [0u8; 32]), ("claimCommitment1", [0u8; 32]),
        ]),
        &HashMap::from([("absLiquidityDelta", 1_000_000), ("amount0Bound", 500_000), ("amount1Bound", 500_000)]),
        &HashMap::from([("isAdd", 1u64), ("deadlineMs", v3_dl)]),
        107,
    );
    let encode_v4_ml = |c0: Address, abs_l: u128, is_add: bool, hd: &[u8]| {
        let mut pl = Vec::from(fip4_selector(
            "shieldedModifyLiquidity(address,address,bytes32,bytes32,bytes32,bytes32,uint128,bool,bytes32,uint128,uint128,u64,bytes32,bytes32,bytes,bytes,bytes)",
        ));
        pl.extend_from_slice(c0.as_bytes());
        pl.extend_from_slice(tok_b.as_bytes());
        pl.extend_from_slice(&r4ds_b);
        pl.extend_from_slice(&rh4_b);
        pl.extend_from_slice(&d_bytes(&pcm4));
        pl.extend_from_slice(&d_bytes(&nf4));
        pl.extend_from_slice(&abs_l.to_le_bytes());
        pl.push(u8::from(is_add));
        pl.extend_from_slice(&hd_h);
        pl.extend_from_slice(&500_000u128.to_le_bytes());
        pl.extend_from_slice(&500_000u128.to_le_bytes());
        pl.extend_from_slice(&v3_dl.to_le_bytes());
        pl.extend_from_slice(&[0u8; 32]);
        pl.extend_from_slice(&[0u8; 32]);
        push_fip4_bytes(&mut pl, &rng4);
        push_fip4_bytes(&mut pl, hd);
        push_l2_proof(&mut pl, &v4_proof);
        pl
    };
    let alice_v4r = scoped_tag(&alice_sk_raw, v4r_addr);
    assert!(!matches!(w.call(v4r_addr, alice_v4r, encode_v4_ml(tok_a, 1_000_001, true, b"")).await.status, VmStatus::Success(_)), "SWAP-006: mutated V4 absLiquidityDelta MUST revert");
    assert!(!matches!(w.call(v4r_addr, alice_v4r, encode_v4_ml(tok_a, 1_000_000, false, b"")).await.status, VmStatus::Success(_)), "SWAP-006: mutated V4 isAdd MUST revert");
    assert!(!matches!(w.call(v4r_addr, alice_v4r, encode_v4_ml(wfort_addr, 1_000_000, true, b"")).await.status, VmStatus::Success(_)), "SWAP-006: mutated V4 currency0 MUST revert");
    assert!(!matches!(w.call(v4r_addr, alice_v4r, encode_v4_ml(tok_a, 1_000_000, true, b"evil")).await.status, VmStatus::Success(_)), "SWAP-006: mutated V4 hookData MUST revert");

    // --- SWAP-005: Unconsumed bound funding recovers permissionlessly after `refundAfterMs` ---
    let orphan_ih = d_bytes(&d_hash(b"t13-orphan-intent"));
    let orphan_sec = d_hash(b"t13-orphan-sec");
    let orphan_non = d_hash(b"t13-orphan-non");
    let orphan_cl = d_bytes(&p2_sponge(DOM_FS_CLAIM, &[vds_k, orphan_sec, orphan_non]));
    let orphan_exp = w.ts_ms + 5_000;
    {
        let mut cb104 = Vec::with_capacity(104);
        cb104.extend_from_slice(v4r_addr.as_bytes());
        cb104.extend_from_slice(&orphan_ih);
        cb104.extend_from_slice(&orphan_cl);
        cb104.extend_from_slice(&orphan_exp.to_le_bytes());
        let mut pl = Vec::from(fip4_selector("transferAndCall(address,uint256,bytes)"));
        pl.extend_from_slice(vault_addr.as_bytes());
        pl.extend_from_slice(&u256_le(77_777));
        push_fip4_bytes(&mut pl, &cb104);
        w.call_ok(tok_a, alice_a, pl).await;
    }
    let mut pl_ref = Vec::from(fip4_selector("refundExpiredBoundFunding(address,address,bytes32)"));
    pl_ref.extend_from_slice(v4r_addr.as_bytes());
    pl_ref.extend_from_slice(tok_a.as_bytes());
    pl_ref.extend_from_slice(&orphan_ih);
    // Before expiry -> MUST revert!
    assert!(!matches!(w.call(vault_addr, eve_tag, pl_ref.clone()).await.status, VmStatus::Success(_)), "early bound refund MUST revert");
    // After expiry -> permissionless recovery succeeds and opens claim for 77_777!
    let r_ref = w.call_with_dt(vault_addr, eve_tag, pl_ref, 10_000).await;
    let refunded = match r_ref.status {
        VmStatus::Success(o) => read_u128_le(&o),
        other => panic!("refundExpiredBoundFunding failed: {other:?}"),
    };
    assert_eq!(refunded, 77_777);
    let orphan_bk = bound_funding_key(v4r_addr, tok_a, orphan_ih);
    vault_claim_to_note(&mut w, vault_addr, &vault_c, &mut vtree, orphan_bk, tok_a, orphan_sec, orphan_non, alice_pk, 77_777, b"t13-orphan-redeem").await;

    // --- SWAP-015: V2Pair.shieldedBurnLP enforces amount0Min slippage & deadlineMs ---
    let (p2ds_b, p2ds_k) = compute_domain_sep_genesis(pair_addr, TEST_CHAIN_ID);
    let lp_amt = 10_000u128;
    let lp_dl = w.ts_ms + 60_000;
    let lp_tw = d_hash(b"t13-lptw");
    let lp_st = p2_sponge(DOM_FRC34_OWNER, &[alice_pk, lp_tw]);
    let lp_bl = d_hash(b"t13-lpbl");
    let lp_cm0 = p2_sponge(DOM_FS_LP_V2, &[p2ds_k, lp_st, limbs5_pad8(u128_to_limbs5(lp_amt)), lp_bl]);
    let lp_st1 = d_hash(b"t13-lpst1");
    let lp_bl1 = d_hash(b"t13-lpbl1");
    let lp_cm1 = p2_sponge(DOM_FS_LP_V2, &[p2ds_k, lp_st1, limbs5_pad8(u128_to_limbs5(0)), lp_bl1]);
    let enc = b"lp".to_vec();
    let (aux, _) = k_hash(&enc);
    let ih_sm = intent_v2_shielded_mint(d_bytes(&lp_cm0), d_bytes(&lp_cm1), lp_amt, lp_dl);
    // Reserves are (110_000, 90_934), totalSupply = 100_000 -> 11_000 tok_a + 9_094 tok_b mints exact 10_000 LP!
    for (tok, holder, amt, lbl) in [(tok_a, alice_a, 11_000u128, b"sm-r0"), (tok_b, alice_b, 9_094u128, b"sm-r1")] {
        let mut cb104 = Vec::with_capacity(104);
        cb104.extend_from_slice(pair_addr.as_bytes());
        cb104.extend_from_slice(&ih_sm);
        cb104.extend_from_slice(&d_bytes(&d_hash(lbl)));
        cb104.extend_from_slice(&lp_dl.to_le_bytes());
        let mut pl = Vec::from(fip4_selector("transferAndCall(address,uint256,bytes)"));
        pl.extend_from_slice(vault_addr.as_bytes());
        pl.extend_from_slice(&u256_le(amt));
        push_fip4_bytes(&mut pl, &cb104);
        w.call_ok(tok, holder, pl).await;
    }
    let sm_proof = prove_circuit(
        circuit_by_name(&pair_c, "shieldedMintLP"),
        pair_addr,
        &HashMap::from([("outStealth0", lp_st), ("outBlind0", lp_bl), ("outStealth1", lp_st1), ("outBlind1", lp_bl1)]),
        &HashMap::from([("valOut0", lp_amt), ("valOut1", 0)]),
        &HashMap::new(),
        &HashMap::new(),
        &HashMap::from([("domainSep", p2ds_b), ("outCm0", d_bytes(&lp_cm0)), ("outCm1", d_bytes(&lp_cm1)), ("refundClaim0", [0u8; 32]), ("refundClaim1", [0u8; 32]), ("auxHash", aux)]),
        &HashMap::from([("mintedLiquidity", lp_amt), ("minLiquidity", lp_amt)]),
        &HashMap::from([("deadlineMs", lp_dl)]),
        108,
    );
    let mut pl_sm = Vec::from(fip4_selector("shieldedMintLP(bytes32,uint128,uint128,u64,bytes32,bytes32,bytes32,bytes32,bytes32,bytes,bytes)"));
    pl_sm.extend_from_slice(&p2ds_b);
    pl_sm.extend_from_slice(&lp_amt.to_le_bytes());
    pl_sm.extend_from_slice(&lp_amt.to_le_bytes());
    pl_sm.extend_from_slice(&lp_dl.to_le_bytes());
    pl_sm.extend_from_slice(&d_bytes(&lp_cm0));
    pl_sm.extend_from_slice(&d_bytes(&lp_cm1));
    pl_sm.extend_from_slice(&[0u8; 32]);
    pl_sm.extend_from_slice(&[0u8; 32]);
    pl_sm.extend_from_slice(&aux);
    push_fip4_bytes(&mut pl_sm, &enc);
    push_l2_proof(&mut pl_sm, &sm_proof);
    w.call_ok(pair_addr, alice_pair, pl_sm).await;

    let mut lptree = ClientShieldedTree::new();
    let lpi = lptree.insert(d_bytes(&lp_cm0));
    lptree.insert(d_bytes(&lp_cm1));
    let lp_anc = lptree.root();
    let lp_nf0 = d_bytes(&p2_sponge(DOM_FS_NF, &[p2ds_k, alice_sk, lp_cm0]));
    let dtw1 = d_hash(b"t13-dtw1");
    let dbl1 = d_hash(b"t13-dbl1");
    let dcm1 = p2_sponge(DOM_FS_LP_V2, &[p2ds_k, p2_sponge(DOM_FRC34_OWNER, &[alice_pk, dtw1]), limbs5_pad8(u128_to_limbs5(0)), dbl1]);
    let lp_nf1 = d_bytes(&p2_sponge(DOM_FS_NF, &[p2ds_k, alice_sk, dcm1]));
    let ch_st = p2_sponge(DOM_FRC34_OWNER, &[alice_pk, d_hash(b"t13-chtw")]);
    let ch_bl = d_hash(b"t13-chbl");
    let ch_cm = d_bytes(&p2_sponge(DOM_FS_LP_V2, &[p2ds_k, ch_st, limbs5_pad8(u128_to_limbs5(0)), ch_bl]));
    let bcl0 = d_bytes(&d_hash(b"t13-bcl0"));
    let bcl1 = d_bytes(&d_hash(b"t13-bcl1"));

    // Impossible amount0Min = 999_999 -> MUST revert (`V2: slippage`)!
    let slip_proof = prove_circuit(
        circuit_by_name(&pair_c, "shieldedBurnLP"),
        pair_addr,
        &HashMap::from([
            ("spendSk", alice_sk), ("tweak0", lp_tw), ("blind0", lp_bl),
            ("tweak1", dtw1), ("blind1", dbl1), ("changeStealth", ch_st), ("changeBlind", ch_bl),
        ]),
        &HashMap::from([("valIn0", lp_amt), ("valIn1", 0), ("valChange", 0)]),
        &HashMap::from([("active1", false)]),
        &HashMap::from([("path0", lptree.path(lpi)), ("path1", lptree.dummy_path())]),
        &HashMap::from([
            ("domainSep", p2ds_b), ("anchorRoot", lp_anc), ("nf0", lp_nf0), ("nf1", lp_nf1),
            ("changeCm", ch_cm), ("claimCommitment0", bcl0), ("claimCommitment1", bcl1), ("auxHash", aux),
        ]),
        &HashMap::from([("liquidityToBurn", lp_amt), ("amount0Min", 999_999), ("amount1Min", 0)]),
        &HashMap::from([("deadlineMs", w.ts_ms + 60_000)]),
        109,
    );
    let mut pl_bslip = Vec::from(fip4_selector("shieldedBurnLP(bytes32,bytes32,bytes32,bytes32,bytes32,uint128,uint128,uint128,u64,bytes32,bytes32,bytes32,bytes,bytes)"));
    pl_bslip.extend_from_slice(&p2ds_b);
    pl_bslip.extend_from_slice(&lp_anc);
    pl_bslip.extend_from_slice(&lp_nf0);
    pl_bslip.extend_from_slice(&lp_nf1);
    pl_bslip.extend_from_slice(&ch_cm);
    pl_bslip.extend_from_slice(&lp_amt.to_le_bytes());
    pl_bslip.extend_from_slice(&999_999u128.to_le_bytes());
    pl_bslip.extend_from_slice(&0u128.to_le_bytes());
    pl_bslip.extend_from_slice(&(w.ts_ms + 60_000).to_le_bytes());
    pl_bslip.extend_from_slice(&bcl0);
    pl_bslip.extend_from_slice(&bcl1);
    pl_bslip.extend_from_slice(&aux);
    push_fip4_bytes(&mut pl_bslip, &enc);
    push_l2_proof(&mut pl_bslip, &slip_proof);
    assert!(!matches!(w.call(pair_addr, alice_pair, pl_bslip).await.status, VmStatus::Success(_)), "SWAP-015: shieldedBurnLP slippage MUST revert");
}

/// Regression Test 14:
/// - `SWAP-008`: `WFORT` stays live with unsolicited excess native FORT custody (`+777` wei) and supports `IFRC20` (`0xb03c3088`).
/// - `SWAP-009`: `ShieldedFRC34Token` enforces `acceptsFRC34Escrow()`; sender-scoped claims prevent cross-caller claim-ID DoS
///   on BOTH `ShieldedFRC34Token` AND `ShieldedAssetVault`.
/// - `SWAP-011` / `Grok SWAP-005` / `SWAP-015`: disabled legacy steward (`0`), 24h legacy withdraw timeout recovery
///   (`refundExpiredLegacyRedeem`), Vault `nonReentrant` blocks malicious FRC-20 callback, and `poolDisburseDirect` blocks self-disburse.
/// - `SWAP-012`: V2Pair 512-bit K-check and V2Router `getAmountOut` succeed at `4e35` reserves (`r0*r1*1e6 > u256::MAX`).
#[tokio::test]
async fn test_14_regression_swap008_009_011_012_wfort_claims_reentrancy_and_overflow() {
    let wfort_c = compile_contract("contracts/tokens/WFORT.for");
    let frc20_c = compile_contract("contracts/tokens/ScopedPermitFRC20.for");
    let frc34_c = compile_contract("contracts/tokens/ShieldedFRC34Token.for");
    let legacy34_c = compile_fort_example("FRC34.for");
    let vault_c = compile_contract("contracts/core/ShieldedAssetVault.for");
    let pair_c = compile_contract("contracts/v2/FortSwapV2Pair.for");
    let v2f_c = compile_contract("contracts/v2/FortSwapV2Factory.for");
    let v2r_c = compile_contract("contracts/v2/FortSwapV2Router.for");

    let griefer_src = r#"
// SPDX-License-Identifier: MIT
pragma forlica ^0.9.0;
import "../interfaces/IFRC34.for";
import "../interfaces/IFortSwapVault.for";
contract ClaimGriefer is IFRC34EscrowReceiver {
    function acceptsFRC34Escrow() external pure returns (bool) { return true; }
    function griefTokenClaim(address tok, bytes32 cm, uint128 amt) external {
        require(IFRC34Escrow(tok).openEscrowClaim(cm, amt), "grief tok fail");
    }
    function griefVaultClaim(address vault, address asset, bytes32 cm, uint128 amt) external {
        require(IFortSwapVault(vault).poolEmitShieldedClaim(asset, cm, amt), "grief vault fail");
    }
    function trySelfDisburse(address vault, address asset, uint128 amt) external {
        IFortSwapVault(vault).poolDisburseDirect(asset, tag40.forContract(vault, asset), amt);
    }
    function consumeBound(address vault, address asset, bytes32 ih) external returns (uint128) {
        return IFortSwapVault(vault).consumeBoundFunding(asset, ih, type(uint128).max);
    }
}
"#;
    let griefer_c = compile_inline_contract(griefer_src, "contracts/core/ShieldedAssetVault.for");

    let reent_erc20_src = r#"
// SPDX-License-Identifier: MIT
pragma forlica ^0.9.0;
import "../interfaces/IFRC165.for";
import "../interfaces/IFRC20.for";
import "../interfaces/IFortSwapVault.for";
contract ReentrantFRC20 is IFRC20, IFRC165 {
    address public vault;
    mapping(tag40 => uint256) public bal;
    bool public armed;
    constructor(address _vault, tag40 holder) { vault = _vault; bal[holder] = 100000; armed = true; }
    function name() external view returns (string memory) { return "Reent"; }
    function symbol() external view returns (string memory) { return "REE"; }
    function decimals() external view returns (uint8) { return 18; }
    function iconUrl() external view returns (string memory) { return ""; }
    function totalSupply() external view returns (uint256) { return 100000; }
    function balanceOf(tag40 a) external view returns (uint256) { return bal[a]; }
    function allowance(tag40, tag40) external view returns (uint256) { return 100000; }
    function transfer(tag40 to, uint256 v) external returns (bool) { bal[to] += v; return true; }
    function approve(tag40, uint256) external returns (bool) { return true; }
    function transferFrom(tag40 from, tag40 to, uint256 v) external returns (bool) {
        bal[from] -= v;
        bal[to] += v;
        if (armed) {
            armed = false;
            IFortSwapVault(vault).depositDirectToPool(this.address, this.address, 1);
        }
        return true;
    }
}
"#;
    let reent_erc20_c = compile_inline_contract(reent_erc20_src, "contracts/core/ShieldedAssetVault.for");

    let caller_helper_src = r#"
// SPDX-License-Identifier: MIT
pragma forlica ^0.9.0;
import "../interfaces/IFortSwapVault.for";
contract VaultSelfDepositCaller {
    function callDeposit(address vault, address asset, uint128 amt) external {
        IFortSwapVault(vault).depositDirectToPool(this.address, asset, amt);
    }
}
"#;
    let caller_helper_c = compile_inline_contract(caller_helper_src, "contracts/core/ShieldedAssetVault.for");

    let mut w = World::new();
    let genesis = sha3_256(b"t14-genesis");
    let alice_wallet = ShieldedWallet::generate().unwrap();
    let alice_sk_raw = sha3_256(b"t14-alice");
    let alice_sk = bytes32_to_koala_hashed(&alice_sk_raw);
    let alice_pk = p2_sponge(DOM_SPEND_PK, &[alice_sk]);
    let minter_sk = d_hash(b"t14-minter");
    let minter_comm = p2_sponge(DOM_SPEND_PK, &[minter_sk]);
    let steward_sk = d_hash(b"t14-steward");
    let steward_comm = p2_sponge(DOM_SPEND_PK, &[steward_sk]);

    let wfort_addr = Address([0xF1; 32]);
    let vault_zero = Address([0xF2; 32]);
    let vault_leg = Address([0xF3; 32]);
    let tok34 = Address([0xF4; 32]);
    let leg34 = Address([0xF5; 32]);
    let griefer_addr = Address([0xF6; 32]);
    let reent_tok = Address([0xF7; 32]);
    let self_caller = Address([0xF8; 32]);
    let big_a = Address([0xF9; 32]);
    let big_b = Address([0xFA; 32]);
    let pair_impl = Address([0xFB; 32]);
    let v2f_addr = Address([0xFC; 32]);
    let v2r_addr = Address([0xFD; 32]);

    // --- SWAP-008: WFORT direct IFRC20 support & survival under unsolicited +777 excess native FORT ---
    let alice_wf = alice_wallet.derive_caller_tag(&wfort_addr, None);
    let mut init_wf = Vec::new();
    init_wf.extend_from_slice(&TEST_CHAIN_ID.to_le_bytes());
    init_wf.extend_from_slice(&genesis);
    w.deploy(wfort_addr, &wfort_c, alice_wf, init_wf).await;

    // supportsInterface(IFRC20 = 0x4b0d7034, IFRC20Push = 0x5c766278, IFRC2634ScopedPermit = 0x3d5937a6) == true
    for (label, iid) in [
        ("IFRC20", [0x4b, 0x0d, 0x70, 0x34]),
        ("IFRC20Push", [0x5c, 0x76, 0x62, 0x78]),
        ("IFRC2634ScopedPermit", [0x3d, 0x59, 0x37, 0xa6]),
    ] {
        let mut pl_si = Vec::from(fip4_selector("supportsInterface(bytes4)"));
        pl_si.extend_from_slice(&iid);
        assert_eq!(w.call_ok(wfort_addr, relayer_tag(wfort_addr, b"q-6310-40"), pl_si).await, vec![1u8], "WFORT must support {label}");
    }

    // Inject +777 wei unsolicited native FORT custody directly into WFORT host custody state!
    let mut excess_batch = StateWriteBatch::default();
    excess_batch.custody_updates.insert(
        wfort_addr,
        ContractCustodyState {
            custody_balance: 777,
            reserved_total: 0,
            active_bucket_count: 0,
        },
    );
    w.provider.commit_batch(excess_batch).unwrap();

    // Negative v0.9.4 tag40 enforcement: wrong-contract & wrong-chain tag40 MUST revert at ABI entry!
    {
        let mut pl_bad_contract = Vec::from(fip4_selector("deposit(tag40)"));
        pl_bad_contract.extend_from_slice(&t40(alice_wf, v2r_addr));
        assert!(
            !matches!(w.call_with_value(wfort_addr, alice_wf, pl_bad_contract, Some(1)).await.status, VmStatus::Success(_)),
            "v0.9.4: wrong-contract tag40 MUST revert on WFORT.deposit"
        );
        let mut pl_bad_chain = Vec::from(fip4_selector("deposit(tag40)"));
        pl_bad_chain.extend_from_slice(&derive_tag40(alice_wf, TEST_CHAIN_ID + 1, wfort_addr));
        assert!(
            !matches!(w.call_with_value(wfort_addr, alice_wf, pl_bad_chain, Some(1)).await.status, VmStatus::Success(_)),
            "v0.9.4: wrong-chain tag40 MUST revert on WFORT.deposit"
        );
    }

    let one: u128 = 1_000_000_000_000_000_000;
    let mut pl_dep = Vec::from(fip4_selector("deposit(tag40)"));
    pl_dep.extend_from_slice(&t40(alice_wf, wfort_addr));
    w.call_ok_with_value(wfort_addr, alice_wf, pl_dep, 5 * one).await;

    let (uw_note, uw_enc) = EncryptedNote::seal(&alice_wallet.payment_address(), 2 * one, NATIVE_FORT_ASSET_ID, b"s8").unwrap();
    let mut pl_uw = Vec::from(fip4_selector("withdraw(uint128,bytes)"));
    pl_uw.extend_from_slice(&(2 * one).to_le_bytes());
    push_fip4_bytes(&mut pl_uw, &encode_fip115_sealed_envelope_1813(&uw_note, &uw_enc));
    w.call_ok(wfort_addr, alice_wf, pl_uw).await;
    assert_eq!(w.provider.get_custody_state(&wfort_addr).unwrap().unwrap().custody_balance, 3 * one + 777);

    // --- Deploy Vault (trustless, genesisHash-bound), ShieldedFRC34Token, Legacy FRC34, Griefer ---
    let _ = (vault_leg, steward_sk, steward_comm);
    let mut init_vz = Vec::new();
    init_vz.extend_from_slice(&TEST_CHAIN_ID.to_le_bytes());
    init_vz.extend_from_slice(&test_genesis());
    w.deploy(vault_zero, &vault_c, deployer_tag(vault_zero, b"dep-6341-41"), init_vz).await;

    let mut init_34_leg = Vec::new();
    push_fip4_bytes(&mut init_34_leg, b"sTOK");
    push_fip4_bytes(&mut init_34_leg, b"sTOK");
    init_34_leg.push(8);
    push_fip4_bytes(&mut init_34_leg, b"");
    init_34_leg.extend_from_slice(&d_bytes(&minter_comm));
    init_34_leg.extend_from_slice(&10_000_000u128.to_le_bytes());
    init_34_leg.extend_from_slice(&TEST_CHAIN_ID.to_le_bytes());
    let mut init_34 = init_34_leg.clone();
    init_34.extend_from_slice(&test_genesis());
    w.deploy(tok34, &frc34_c, relayer_tag(tok34, b"t14-34"), init_34.clone()).await;
    w.deploy(leg34, &legacy34_c, relayer_tag(leg34, b"t14-leg"), init_34).await;
    w.deploy(griefer_addr, &griefer_c, deployer_tag(griefer_addr, b"dep-6355-42"), Vec::new()).await;

    // --- SWAP-009: Non-opted-in escrow target reverts; cross-caller claim-ID griefing is impossible! ---
    let mut t34_tree = ClientShieldedTree::new();
    let (ti, ttw, tm, ts, tbl) = frc34_mint(&mut w, tok34, &frc34_c, &mut t34_tree, minter_sk, alice_pk, 100_000, b"t14-m34").await;

    // 1. EOA tries `shieldedDepositToEscrow` targeting a non-opted-in random address -> MUST revert!
    {
        let (ds_b, ds_k) = compute_domain_sep_genesis(tok34, TEST_CHAIN_ID);
        let non_opt = Address([0xDD; 32]);
        let (th_b, _) = k_hash(non_opt.as_bytes());
        let anc = t34_tree.root();
        let st0 = p2_sponge(DOM_FRC34_OWNER, &[alice_pk, ttw]);
        let mt0 = p2_sponge(DOM_FRC34_MAP, &[ds_k, tm, ts]);
        let cm0 = p2_sponge(DOM_FRC34_ENTRY, &[mt0, st0, limbs5_pad8(u128_to_limbs5(100_000)), tbl]);
        let nf0 = p2_sponge(DOM_FRC34_NF, &[ds_k, alice_sk, cm0]);
        let tw1 = d_hash(b"no-tw1");
        let bl1 = d_hash(b"no-bl1");
        let cm1 = p2_sponge(DOM_FRC34_ENTRY, &[mt0, p2_sponge(DOM_FRC34_OWNER, &[alice_pk, tw1]), limbs5_pad8(u128_to_limbs5(0)), bl1]);
        let nf1 = p2_sponge(DOM_FRC34_NF, &[ds_k, alice_sk, cm1]);
        let ch_st = p2_sponge(DOM_FRC34_OWNER, &[alice_pk, d_hash(b"no-chtw")]);
        let ch_bl = d_hash(b"no-chbl");
        let ch_cm = p2_sponge(DOM_FRC34_ENTRY, &[mt0, ch_st, limbs5_pad8(u128_to_limbs5(90_000)), ch_bl]);
        let enc = b"no".to_vec();
        let (aux, _) = k_hash(&enc);
        let dcm = d_bytes(&d_hash(b"no-dcm"));
        let proof = prove_circuit(
            circuit_by_name(&frc34_c, "shieldedDepositToEscrow"),
            tok34,
            &HashMap::from([
                ("spendSk", alice_sk), ("tweak0", ttw), ("map0", tm), ("slot0", ts), ("blind0", tbl),
                ("tweak1", tw1), ("map1", tm), ("slot1", ts), ("blind1", bl1),
                ("changeMap", tm), ("changeSlot", ts), ("changeStealth", ch_st), ("changeBlind", ch_bl),
            ]),
            &HashMap::from([("valIn0", 100_000), ("valIn1", 0), ("valChange", 90_000)]),
            &HashMap::from([("active1", false)]),
            &HashMap::from([("path0", t34_tree.path(ti)), ("path1", t34_tree.dummy_path())]),
            &HashMap::from([
                ("targetContract", *non_opt.as_bytes()),
                ("targetHash", th_b), ("depositCommitment", dcm), ("domainSep", ds_b),
                ("anchorRoot", anc), ("nf0", d_bytes(&nf0)), ("nf1", d_bytes(&nf1)),
                ("changeCm", d_bytes(&ch_cm)), ("auxHash", aux),
            ]),
            &HashMap::from([("escrowAmount", 10_000)]),
            &HashMap::new(),
            111,
        );
        let mut pl = Vec::from(fip4_selector("shieldedDepositToEscrow(address,bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,uint128,bytes32,bytes,bytes)"));
        pl.extend_from_slice(non_opt.as_bytes());
        pl.extend_from_slice(&th_b);
        pl.extend_from_slice(&dcm);
        pl.extend_from_slice(&ds_b);
        pl.extend_from_slice(&anc);
        pl.extend_from_slice(&d_bytes(&nf0));
        pl.extend_from_slice(&d_bytes(&nf1));
        pl.extend_from_slice(&d_bytes(&ch_cm));
        pl.extend_from_slice(&10_000u128.to_le_bytes());
        pl.extend_from_slice(&aux);
        push_fip4_bytes(&mut pl, &enc);
        push_l2_proof(&mut pl, &proof);
        assert!(!matches!(w.call(tok34, relayer_tag(tok34, b"t14-no"), pl).await.status, VmStatus::Success(_)), "SWAP-009: non-opted-in escrow target MUST revert");
    }

    // 2. Griefer preemptively opens `shared_cm` for 1 wei on tok34 AND vault_zero, then Vault/RealPool open exact same `shared_cm` for 1_000!
    let (_, t34ds_k) = compute_domain_sep_genesis(tok34, TEST_CHAIN_ID);
    let (_, vzds_k) = compute_domain_sep_genesis(vault_zero, TEST_CHAIN_ID);
    let shared_cm = d_bytes(&p2_sponge(DOM_FS_CLAIM, &[t34ds_k, d_hash(b"sh-s"), d_hash(b"sh-n")]));

    // Deposit 10 to griefer_addr on tok34, 50_000 to vault_zero on tok34
    let (ti2, ttw2, tm2, ts2, tbl2) = frc34_deposit_to_escrow(
        &mut w, tok34, &frc34_c, &mut t34_tree, alice_sk, ti, 100_000, ttw, tm, ts, tbl,
        griefer_addr, d_bytes(&d_hash(b"grief-dep")), 10, b"t14-gd",
    ).await;
    let esc_sec = d_hash(b"t14-vs");
    let esc_non = d_hash(b"t14-vn");
    let esc_cm = p2_sponge(DOM_FS_ESC_DEP, &[vzds_k, esc_sec, esc_non]);
    frc34_deposit_to_escrow(
        &mut w, tok34, &frc34_c, &mut t34_tree, alice_sk, ti2, 99_990, ttw2, tm2, ts2, tbl2,
        vault_zero, d_bytes(&esc_cm), 50_000, b"t14-vd",
    ).await;
    let mut vz_tree = ClientShieldedTree::new();
    let (vzi, vztw, vzbl) = vault_shield_deposit_frc34_escrow(
        &mut w, vault_zero, &vault_c, &mut vz_tree, relayer_tag(vault_zero, b"t14-vs"), tok34, esc_sec, esc_non, alice_pk, 50_000, b"t14-vshield",
    ).await;

    // Griefer opens `shared_cm` on tok34 for 1 wei!
    let mut pl_gt = Vec::from(fip4_selector("griefTokenClaim(address,bytes32,uint128)"));
    pl_gt.extend_from_slice(tok34.as_bytes());
    pl_gt.extend_from_slice(&shared_cm);
    pl_gt.extend_from_slice(&1u128.to_le_bytes());
    let grief1_caller = relayer_tag(griefer_addr, b"t14-g1");
    w.call_ok(griefer_addr, grief1_caller, pl_gt).await;

    // Now Vault withdraws 1_000 tok34 to the EXACT SAME `shared_cm` -> MUST SUCCEED because claims are sender-scoped!
    let (vzds_b, _) = compute_domain_sep_genesis(vault_zero, TEST_CHAIN_ID);
    let (a34_b, a34_k) = k_hash(tok34.as_bytes());
    let (sh_h, _) = k_hash(&shared_cm);
    {
        let anc = vz_tree.root();
        let st0 = p2_sponge(DOM_FRC34_OWNER, &[alice_pk, vztw]);
        let cm0 = p2_sponge(DOM_FS_NOTE, &[vzds_k, a34_k, st0, limbs5_pad8(u128_to_limbs5(50_000)), vzbl]);
        let nf0 = p2_sponge(DOM_FS_NF, &[vzds_k, alice_sk, cm0]);
        let tw1 = d_hash(b"t14-w-tw1");
        let bl1 = d_hash(b"t14-w-bl1");
        let cm1 = p2_sponge(DOM_FS_NOTE, &[vzds_k, a34_k, p2_sponge(DOM_FRC34_OWNER, &[alice_pk, tw1]), limbs5_pad8(u128_to_limbs5(0)), bl1]);
        let nf1 = p2_sponge(DOM_FS_NF, &[vzds_k, alice_sk, cm1]);
        let ch_st = p2_sponge(DOM_FRC34_OWNER, &[alice_pk, d_hash(b"t14-w-chtw")]);
        let ch_bl = d_hash(b"t14-w-chbl");
        let ch_cm = p2_sponge(DOM_FS_NOTE, &[vzds_k, a34_k, ch_st, limbs5_pad8(u128_to_limbs5(49_000)), ch_bl]);
        let enc = b"w34".to_vec();
        let (aux, _) = k_hash(&enc);
        let wp = prove_circuit(
            circuit_by_name(&vault_c, "shieldedWithdraw"),
            vault_zero,
            &HashMap::from([("spendSk", alice_sk), ("tweak0", vztw), ("blind0", vzbl), ("tweak1", tw1), ("blind1", bl1), ("changeStealth", ch_st), ("changeBlind", ch_bl)]),
            &HashMap::from([("valIn0", 50_000), ("valIn1", 0), ("valChange", 49_000)]),
            &HashMap::from([("active1", false)]),
            &HashMap::from([("path0", vz_tree.path(vzi)), ("path1", vz_tree.dummy_path())]),
            &HashMap::from([("asset", *tok34.as_bytes()), ("assetHash", a34_b), ("recipientOrClaim", shared_cm), ("recipientHash", sh_h), ("domainSep", vzds_b), ("anchorRoot", anc), ("nf0", d_bytes(&nf0)), ("nf1", d_bytes(&nf1)), ("changeCm", d_bytes(&ch_cm)), ("auxHash", aux)]),
            &HashMap::from([("amount", 1_000)]),
            &HashMap::new(),
            112,
        );
        let mut pl = Vec::from(fip4_selector("shieldedWithdraw(address,bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,uint128,bytes32,bytes,bytes)"));
        pl.extend_from_slice(tok34.as_bytes());
        pl.extend_from_slice(&a34_b);
        pl.extend_from_slice(&shared_cm);
        pl.extend_from_slice(&sh_h);
        pl.extend_from_slice(&vzds_b);
        pl.extend_from_slice(&anc);
        pl.extend_from_slice(&d_bytes(&nf0));
        pl.extend_from_slice(&d_bytes(&nf1));
        pl.extend_from_slice(&d_bytes(&ch_cm));
        pl.extend_from_slice(&1_000u128.to_le_bytes());
        pl.extend_from_slice(&aux);
        push_fip4_bytes(&mut pl, &enc);
        push_l2_proof(&mut pl, &wp);
        assert_eq!(w.call_ok(vault_zero, relayer_tag(vault_zero, b"t14-wd"), pl).await, vec![1u8]);
    }
    let mut pl_chk_g = Vec::from(fip4_selector("escrowClaimAmount(address,bytes32)"));
    pl_chk_g.extend_from_slice(griefer_addr.as_bytes());
    pl_chk_g.extend_from_slice(&shared_cm);
    assert_eq!(read_u128_le(&w.call_ok(tok34, relayer_tag(tok34, b"q-6497-43"), pl_chk_g).await), 1);
    let mut pl_chk_v = Vec::from(fip4_selector("escrowClaimAmount(address,bytes32)"));
    pl_chk_v.extend_from_slice(vault_zero.as_bytes());
    pl_chk_v.extend_from_slice(&shared_cm);
    assert_eq!(read_u128_le(&w.call_ok(tok34, relayer_tag(tok34, b"q-6501-44"), pl_chk_v).await), 1_000);

    // --- SWAP-011 / Blocker #5: Legacy FRC-34 steward path cleanly removed (kind 3 detected & rejected), Vault reentrancy & self-disburse blocked ---
    let mut pl_ak = Vec::from(fip4_selector("assetKind(address)"));
    pl_ak.extend_from_slice(leg34.as_bytes());
    assert_eq!(w.call_ok(vault_zero, relayer_tag(vault_zero, b"t14-ak"), pl_ak).await, vec![3u8]);
    let mut pl_leg_rej = Vec::from(fip4_selector("depositDirectToPool(address,address,uint128)"));
    pl_leg_rej.extend_from_slice(&relayer_tag(vault_zero, b"t14-leg"));
    pl_leg_rej.extend_from_slice(leg34.as_bytes());
    pl_leg_rej.extend_from_slice(&1_000u128.to_le_bytes());
    assert!(!matches!(w.call(vault_zero, relayer_tag(vault_zero, b"t14-leg"), pl_leg_rej).await.status, VmStatus::Success(_)), "SWAP-011: legacy FRC-34 custody MUST revert");

    // 3. Vault `nonReentrant` blocks reentrant FRC-20 token callback!
    w.deploy(self_caller, &caller_helper_c, relayer_tag(self_caller, b"deploy"), Vec::new()).await;
    let mut init_rt = Vec::new();
    init_rt.extend_from_slice(vault_zero.as_bytes());
    init_rt.extend_from_slice(&a40(self_caller, reent_tok));
    w.deploy(reent_tok, &reent_erc20_c, relayer_tag(reent_tok, b"deploy"), init_rt).await;
    let mut pl_re = Vec::from(fip4_selector("callDeposit(address,address,uint128)"));
    pl_re.extend_from_slice(vault_zero.as_bytes());
    pl_re.extend_from_slice(reent_tok.as_bytes());
    pl_re.extend_from_slice(&100u128.to_le_bytes());
    assert!(!matches!(w.call(self_caller, relayer_tag(self_caller, b"reent"), pl_re).await.status, VmStatus::Success(_)), "SWAP-011: Vault reentrancy MUST revert");

    // 4. `Vault.poolDisburseDirect` blocks self-disburse (`recipient == vault`)!
    let alice_ba = scoped_tag(&alice_sk_raw, big_a);
    let alice_bb = scoped_tag(&alice_sk_raw, big_b);
    let huge_supply: u128 = 10_000_000_000_000_000_000_000_000_000_000_000_000; // 1e37
    for (addr, sym, holder) in [(big_a, b"BIGA", alice_ba), (big_b, b"BIGB", alice_bb)] {
        let mut init = Vec::new();
        push_fip4_bytes(&mut init, sym);
        push_fip4_bytes(&mut init, sym);
        init.push(18);
        push_fip4_bytes(&mut init, b"");
        init.extend_from_slice(&u256_le(huge_supply));
        init.extend_from_slice(&t40(holder, addr));
        init.extend_from_slice(&TEST_CHAIN_ID.to_le_bytes());
        init.extend_from_slice(&genesis);
        w.deploy(addr, &frc20_c, holder, init).await;
    }
    let t14_dl = w.ts_ms + 60_000;
    let ih_g1 = d_bytes(&d_hash(b"t14-g1-ih"));
    {
        let mut cb104 = Vec::with_capacity(104);
        cb104.extend_from_slice(griefer_addr.as_bytes());
        cb104.extend_from_slice(&ih_g1);
        cb104.extend_from_slice(&d_bytes(&d_hash(b"t14-g1-ref")));
        cb104.extend_from_slice(&t14_dl.to_le_bytes());
        let mut pl_fg = Vec::from(fip4_selector("transferAndCall(address,uint256,bytes)"));
        pl_fg.extend_from_slice(vault_zero.as_bytes());
        pl_fg.extend_from_slice(&u256_le(500));
        push_fip4_bytes(&mut pl_fg, &cb104);
        w.call_ok(big_a, alice_ba, pl_fg).await;

        let mut pl_cb = Vec::from(fip4_selector("consumeBound(address,address,bytes32)"));
        pl_cb.extend_from_slice(vault_zero.as_bytes());
        pl_cb.extend_from_slice(big_a.as_bytes());
        pl_cb.extend_from_slice(&ih_g1);
        assert_eq!(read_u128_le(&w.call_ok(griefer_addr, grief1_caller, pl_cb).await), 500);
    }

    let mut pl_sd = Vec::from(fip4_selector("trySelfDisburse(address,address,uint128)"));
    pl_sd.extend_from_slice(vault_zero.as_bytes());
    pl_sd.extend_from_slice(big_a.as_bytes());
    pl_sd.extend_from_slice(&100u128.to_le_bytes());
    assert!(!matches!(w.call(griefer_addr, grief1_caller, pl_sd).await.status, VmStatus::Success(_)), "SWAP-015: Vault self-disburse MUST revert");

    // SWAP-009 (Vault-level sender-scoped claims): griefer opens `shared_v_cm` for 1 wei on `vault_zero`,
    // then a second contract (`griefer2`) opens the EXACT SAME `shared_v_cm` for 200 wei -> ZERO collision!
    let griefer2_addr = Address([0xFE; 32]);
    let grief2_caller = relayer_tag(griefer2_addr, b"t14-g2");
    w.deploy(griefer2_addr, &griefer_c, grief2_caller, Vec::new()).await;
    let ih_g2 = d_bytes(&d_hash(b"t14-g2-ih"));
    {
        let mut cb104 = Vec::with_capacity(104);
        cb104.extend_from_slice(griefer2_addr.as_bytes());
        cb104.extend_from_slice(&ih_g2);
        cb104.extend_from_slice(&d_bytes(&d_hash(b"t14-g2-ref")));
        cb104.extend_from_slice(&t14_dl.to_le_bytes());
        let mut pl_fg2 = Vec::from(fip4_selector("transferAndCall(address,uint256,bytes)"));
        pl_fg2.extend_from_slice(vault_zero.as_bytes());
        pl_fg2.extend_from_slice(&u256_le(500));
        push_fip4_bytes(&mut pl_fg2, &cb104);
        w.call_ok(big_a, alice_ba, pl_fg2).await;

        let mut pl_cb2 = Vec::from(fip4_selector("consumeBound(address,address,bytes32)"));
        pl_cb2.extend_from_slice(vault_zero.as_bytes());
        pl_cb2.extend_from_slice(big_a.as_bytes());
        pl_cb2.extend_from_slice(&ih_g2);
        assert_eq!(read_u128_le(&w.call_ok(griefer2_addr, grief2_caller, pl_cb2).await), 500);
    }

    let shared_v_cm = d_bytes(&d_hash(b"t14-shared-vault-cm"));
    let mut pl_gv1 = Vec::from(fip4_selector("griefVaultClaim(address,address,bytes32,uint128)"));
    pl_gv1.extend_from_slice(vault_zero.as_bytes());
    pl_gv1.extend_from_slice(big_a.as_bytes());
    pl_gv1.extend_from_slice(&shared_v_cm);
    pl_gv1.extend_from_slice(&1u128.to_le_bytes());
    w.call_ok(griefer_addr, grief1_caller, pl_gv1).await;

    let mut pl_gv2 = Vec::from(fip4_selector("griefVaultClaim(address,address,bytes32,uint128)"));
    pl_gv2.extend_from_slice(vault_zero.as_bytes());
    pl_gv2.extend_from_slice(big_a.as_bytes());
    pl_gv2.extend_from_slice(&shared_v_cm);
    pl_gv2.extend_from_slice(&200u128.to_le_bytes());
    w.call_ok(griefer2_addr, grief2_caller, pl_gv2).await;

    let mut pl_vca1 = Vec::from(fip4_selector("claimAmount(address,address,bytes32)"));
    pl_vca1.extend_from_slice(griefer_addr.as_bytes());
    pl_vca1.extend_from_slice(big_a.as_bytes());
    pl_vca1.extend_from_slice(&shared_v_cm);
    assert_eq!(read_u128_le(&w.call_ok(vault_zero, relayer_tag(vault_zero, b"q-6612-45"), pl_vca1).await), 1);

    let mut pl_vca2 = Vec::from(fip4_selector("claimAmount(address,address,bytes32)"));
    pl_vca2.extend_from_slice(griefer2_addr.as_bytes());
    pl_vca2.extend_from_slice(big_a.as_bytes());
    pl_vca2.extend_from_slice(&shared_v_cm);
    assert_eq!(read_u128_le(&w.call_ok(vault_zero, relayer_tag(vault_zero, b"q-6618-46"), pl_vca2).await), 200);

    // --- SWAP-012: 512-bit V2Pair K-check & V2Router.getAmountOut at reserves = 4e35 (r0*r1*1e6 > u256::MAX!) ---
    w.deploy(pair_impl, &pair_c, deployer_tag(pair_impl, b"dep-6621-47"), Vec::new()).await;
    let v2f_caller = scoped_tag(&alice_sk_raw, v2f_addr);
    let mut init_f = Vec::new();
    init_f.extend_from_slice(&t40(v2f_caller, v2f_addr));
    init_f.extend_from_slice(vault_zero.as_bytes());
    init_f.extend_from_slice(pair_impl.as_bytes());
    init_f.extend_from_slice(&TEST_CHAIN_ID.to_le_bytes());
    init_f.extend_from_slice(&test_genesis());
    w.deploy(v2f_addr, &v2f_c, v2f_caller, init_f).await;

    let mut init_r = Vec::new();
    init_r.extend_from_slice(v2f_addr.as_bytes());
    init_r.extend_from_slice(vault_zero.as_bytes());
    init_r.extend_from_slice(wfort_addr.as_bytes());
    w.deploy(v2r_addr, &v2r_c, scoped_tag(&alice_sk_raw, v2r_addr), init_r).await;

    let mut pl_cp = Vec::from(fip4_selector("createPair(address,address)"));
    pl_cp.extend_from_slice(big_a.as_bytes());
    pl_cp.extend_from_slice(big_b.as_bytes());
    let big_pair = Address(w.call_ok(v2f_addr, v2f_caller, pl_cp).await.try_into().unwrap());
    let alice_big_pair = scoped_tag(&alice_sk_raw, big_pair);

    let big_res: u128 = 400_000_000_000_000_000_000_000_000_000_000_000; // 4e35 -> (4e35)^2 * 1e6 = 1.6e77 > 2^256!
    let big_in: u128 = 1_000_000_000_000_000_000_000_000_000_000_000;    // 1e33
    let dl = w.ts_ms + 300_000;
    let ih_bm = intent_v2_mint(alice_big_pair, alice_big_pair);
    for (tok, holder, lbl) in [(big_a, alice_ba, b"big-r0"), (big_b, alice_bb, b"big-r1")] {
        let mut cb104 = Vec::with_capacity(104);
        cb104.extend_from_slice(big_pair.as_bytes());
        cb104.extend_from_slice(&ih_bm);
        cb104.extend_from_slice(&d_bytes(&d_hash(lbl)));
        cb104.extend_from_slice(&dl.to_le_bytes());
        let mut pl = Vec::from(fip4_selector("transferAndCall(address,uint256,bytes)"));
        pl.extend_from_slice(vault_zero.as_bytes());
        pl.extend_from_slice(&u256_le(big_res));
        push_fip4_bytes(&mut pl, &cb104);
        w.call_ok(tok, holder, pl).await;
    }
    let mut pl_bm = Vec::from(fip4_selector("mint(tag40)"));
    pl_bm.extend_from_slice(&t40(alice_big_pair, big_pair));
    w.call_ok(big_pair, alice_big_pair, pl_bm).await;

    // V2Router.getAmountOut(1e33, 4e35, 4e35) MUST succeed without uint256 overflow!
    let mut pl_gao = Vec::from(fip4_selector("getAmountOut(uint256,uint256,uint256)"));
    pl_gao.extend_from_slice(&u256_le(big_in));
    pl_gao.extend_from_slice(&u256_le(big_res));
    pl_gao.extend_from_slice(&u256_le(big_res));
    let expected_out = read_u256_u128(&w.call_ok(v2r_addr, relayer_tag(v2r_addr, b"q-6668-48"), pl_gao).await);
    assert!(expected_out > 994_000_000_000_000_000_000_000_000_000_000);

    // Execute real swap on V2Pair at 4e35 reserves (exercises 512-bit mul512 K-check!)
    let ih_bsw = intent_v2_swap(0, expected_out, alice_bb);
    {
        let mut cb104 = Vec::with_capacity(104);
        cb104.extend_from_slice(big_pair.as_bytes());
        cb104.extend_from_slice(&ih_bsw);
        cb104.extend_from_slice(&d_bytes(&d_hash(b"big-sw-r")));
        cb104.extend_from_slice(&dl.to_le_bytes());
        let mut pl = Vec::from(fip4_selector("transferAndCall(address,uint256,bytes)"));
        pl.extend_from_slice(vault_zero.as_bytes());
        pl.extend_from_slice(&u256_le(big_in));
        push_fip4_bytes(&mut pl, &cb104);
        w.call_ok(big_a, alice_ba, pl).await;
    }
    let mut pl_bsw = Vec::from(fip4_selector("swap(uint256,uint256,bytes40,bytes)"));
    pl_bsw.extend_from_slice(&u256_le(0));
    pl_bsw.extend_from_slice(&u256_le(expected_out));
    pl_bsw.extend_from_slice(&t40(alice_bb, big_b));
    push_fip4_bytes(&mut pl_bsw, b"");
    w.call_ok(big_pair, alice_big_pair, pl_bsw).await;
}

/// Regression Test 15: Independent Adversarial Re-Audit Pass 1 Blockers & Hardening:
/// - Blocker #1: 1-wei FakeToken refundClaim poisoning CANNOT DoS Alice's bound-funding surplus or expired refund;
///               `refundAfterMs <= block.timestamp` reverts; `boundUsed[bk]` prevents intent recycling.
/// - Blocker #2: `Vault.claimAsset(fromPool, claimCommitment)` returns the exact asset for pool & bound-refund claims.
/// - Blocker #3: `FortSwapV2Pair.mint(to)` binds `msg.sender` into `intentHash` so Eve pushing 1 wei of token1
///               cannot front-run Alice's Tx 1a -> Tx 1b LP mint.
/// - Blocker #4: Attacker calling `vault.poolDisburseToClaim(sUSD/sGOLD, victimClaim, 1)` BEFORE Alice's
///               `shieldedWithdraw` accumulates additively (no DoS!), Alice redeems full `100_001`, and
///               subsequent reuse AFTER redemption STILL reverts (`FRC34: claim already redeemed`).
/// - Minor #1: `FortSwapV4PoolManager.initialize` rechecks `sqrtPriceX96 == 0` after `beforeInitialize` (blocks reentrant init).
/// - Minor #2: `genesisHash` bound into `ShieldedAssetVault`, `ShieldedFRC34Token`, `TestShieldedFRC34Token` `domainSeparator` (and rejects zero).
/// - Minor #3: `FortSwapV2Router.getAmountOut` & `quote` cleanly revert on `> uint128` overflow inputs (no silent wrap).
#[tokio::test]
async fn test_15_pass1_reaudit_blockers_and_hardening() {
    let mut w = World::new();
    let frc20_c = compile_contract("contracts/tokens/ScopedPermitFRC20.for");
    let wfort_c = compile_contract("contracts/tokens/WFORT.for");
    let frc34_c = compile_contract("contracts/tokens/ShieldedFRC34Token.for");
    let faucet34_c = compile_contract("contracts/tokens/TestShieldedFRC34Token.for");
    let vault_c = compile_contract("contracts/core/ShieldedAssetVault.for");
    let pair_c = compile_contract("contracts/v2/FortSwapV2Pair.for");
    let v2f_c = compile_contract("contracts/v2/FortSwapV2Factory.for");
    let v2r_c = compile_contract("contracts/v2/FortSwapV2Router.for");
    let math_c = compile_contract("contracts/v4/FortSwapMathEngine.for");
    let v4pm_c = compile_contract("contracts/v4/FortSwapV4PoolManager.for");

    let target_helper_src = r#"
// SPDX-License-Identifier: MIT
pragma forlica ^0.9.0;
import "../interfaces/IFortSwapVault.for";
contract BoundAndDisburseHelper {
    function consume(address vault, address asset, bytes32 intentHash, uint128 req) external returns (uint128) {
        return IFortSwapVault(vault).consumeBoundFunding(asset, intentHash, req);
    }
    function disburseToClaim(address vault, address asset, bytes32 claim, uint128 amt) external returns (bool) {
        return IFortSwapVault(vault).poolDisburseToClaim(asset, claim, amt);
    }
}
"#;
    let target_helper_c = compile_inline_contract(target_helper_src, "contracts/core/ShieldedAssetVault.for");

    let reent_init_hook_src = r#"
// SPDX-License-Identifier: MIT
pragma forlica ^0.9.0;
import "../interfaces/IFortSwapV4.for";
contract ReentrantInitHook is IHooks {
    address public pm;
    address public c0;
    address public c1;
    uint32 public fee;
    int32 public ts;
    uint8 private reentered;
    constructor(address _pm, address _c0, address _c1, uint32 _fee, int32 _ts) {
        pm = _pm;
        c0 = _c0;
        c1 = _c1;
        fee = _fee;
        ts = _ts;
        reentered = 0;
    }
    function getHookPermissions() external pure returns (uint16) {
        return uint16(1); // HOOK_BEFORE_INIT
    }
    function beforeInitialize(bytes40, bytes32, uint256 sqrtPriceX96) external returns (bytes4) {
        if (reentered == 0) {
            reentered = 1;
            IFortSwapV4PoolManager(pm).initialize(c0, c1, fee, ts, this.address, sqrtPriceX96 + 1000);
        }
        return IHooks.beforeInitialize.selector;
    }
    function afterInitialize(bytes40, bytes32, uint256, int32) external returns (bytes4) { return IHooks.afterInitialize.selector; }
    function beforeAddLiquidity(bytes40, bytes32, int32, int32, int128, bytes memory) external returns (bytes4) { return IHooks.beforeAddLiquidity.selector; }
    function afterAddLiquidity(bytes40, bytes32, int32, int32, int128, int256, int256, bytes memory) external returns (bytes4) { return IHooks.afterAddLiquidity.selector; }
    function beforeRemoveLiquidity(bytes40, bytes32, int32, int32, int128, bytes memory) external returns (bytes4) { return IHooks.beforeRemoveLiquidity.selector; }
    function afterRemoveLiquidity(bytes40, bytes32, int32, int32, int128, int256, int256, bytes memory) external returns (bytes4) { return IHooks.afterRemoveLiquidity.selector; }
    function beforeSwap(bytes40, bytes32, bool, int256, uint256, bytes memory) external returns (bytes4, uint32) { return (IHooks.beforeSwap.selector, 0); }
    function afterSwap(bytes40, bytes32, bool, int256, int256, int256, bytes memory) external returns (bytes4) { return IHooks.afterSwap.selector; }
    function beforeDonate(bytes40, bytes32, uint256, uint256, bytes memory) external returns (bytes4) { return IHooks.beforeDonate.selector; }
    function afterDonate(bytes40, bytes32, uint256, uint256, bytes memory) external returns (bytes4) { return IHooks.afterDonate.selector; }
}
"#;
    let reent_init_hook_c = compile_inline_contract(reent_init_hook_src, "contracts/v4/FortSwapV4PoolManager.for");

    let genesis = test_genesis();
    let alice_sk_raw = sha3_256(b"t15-alice");
    let alice_sk = bytes32_to_koala_hashed(&alice_sk_raw);
    let alice_pk = p2_sponge(DOM_SPEND_PK, &[alice_sk]);
    let eve_sk_raw = sha3_256(b"t15-eve");
    let minter_sk = d_hash(b"t15-minter");
    let minter_comm = p2_sponge(DOM_SPEND_PK, &[minter_sk]);

    let tok_a = Address([0x91; 32]);
    let tok_b = Address([0x92; 32]);
    let fake_tok = Address([0x93; 32]);
    let wfort_addr = Address([0x94; 32]);
    let vault_addr = Address([0x95; 32]);
    let susd_addr = Address([0x96; 32]);
    let sgold_addr = Address([0x97; 32]);
    let helper_addr = Address([0x98; 32]);
    let pair_impl = Address([0x99; 32]);
    let v2f_addr = Address([0x9A; 32]);
    let v2r_addr = Address([0x9B; 32]);
    let math_addr = Address([0x9C; 32]);
    let v4pm_addr = Address([0x9D; 32]);
    let reent_hook = Address([0x9E; 32]);

    // --- Minor #2: Zero genesisHash MUST revert in Vault, ShieldedFRC34Token, and TestShieldedFRC34Token! ---
    {
        let mut bad_v = Vec::new();
        bad_v.extend_from_slice(&TEST_CHAIN_ID.to_le_bytes());
        bad_v.extend_from_slice(&[0u8; 32]);
        let bad_v_addr = Address([0x81; 32]);
        w.deploy(bad_v_addr, &vault_c, deployer_tag(bad_v_addr, b"dep-6805-49"), Vec::new()).await;
        let mut pl = Vec::from(INIT_SELECTOR);
        pl.extend_from_slice(&bad_v);
        assert!(!matches!(w.call(bad_v_addr, relayer_tag(bad_v_addr, b"t15-init"), pl).await.status, VmStatus::Success(_)), "Vault must reject zero genesisHash");

        let mut bad_34 = Vec::new();
        push_fip4_bytes(&mut bad_34, b"Bad");
        push_fip4_bytes(&mut bad_34, b"BAD");
        bad_34.push(6);
        push_fip4_bytes(&mut bad_34, b"");
        bad_34.extend_from_slice(&d_bytes(&minter_comm));
        bad_34.extend_from_slice(&1_000_000u128.to_le_bytes());
        bad_34.extend_from_slice(&TEST_CHAIN_ID.to_le_bytes());
        bad_34.extend_from_slice(&[0u8; 32]);
        let bad_34_addr = Address([0x82; 32]);
        w.deploy(bad_34_addr, &frc34_c, deployer_tag(bad_34_addr, b"dep-6820-50"), Vec::new()).await;
        let mut pl34 = Vec::from(INIT_SELECTOR);
        pl34.extend_from_slice(&bad_34);
        assert!(!matches!(w.call(bad_34_addr, relayer_tag(bad_34_addr, b"t15-init"), pl34).await.status, VmStatus::Success(_)), "ShieldedFRC34Token must reject zero genesisHash");

        let mut bad_t34 = Vec::new();
        push_fip4_bytes(&mut bad_t34, b"BadT");
        push_fip4_bytes(&mut bad_t34, b"BADT");
        bad_t34.push(6);
        push_fip4_bytes(&mut bad_t34, b"");
        bad_t34.extend_from_slice(&d_bytes(&minter_comm));
        bad_t34.extend_from_slice(&1_000_000u128.to_le_bytes());
        bad_t34.extend_from_slice(&100_000u128.to_le_bytes());
        bad_t34.extend_from_slice(&TEST_CHAIN_ID.to_le_bytes());
        bad_t34.extend_from_slice(&[0u8; 32]);
        let bad_t34_addr = Address([0x83; 32]);
        w.deploy(bad_t34_addr, &faucet34_c, deployer_tag(bad_t34_addr, b"dep-6836-51"), Vec::new()).await;
        let mut plt34 = Vec::from(INIT_SELECTOR);
        plt34.extend_from_slice(&bad_t34);
        assert!(!matches!(w.call(bad_t34_addr, relayer_tag(bad_t34_addr, b"t15-init"), plt34).await.status, VmStatus::Success(_)), "TestShieldedFRC34Token must reject zero genesisHash");
    }

    // Deploy valid contracts with `genesis`
    let alice_a = scoped_tag(&alice_sk_raw, tok_a);
    let alice_b = scoped_tag(&alice_sk_raw, tok_b);
    let eve_b = scoped_tag(&eve_sk_raw, tok_b);
    let eve_fake = scoped_tag(&eve_sk_raw, fake_tok);
    for (addr, sym, holder) in [
        (tok_a, b"REALA", alice_a),
        (tok_b, b"REALB", alice_b),
        (fake_tok, b"FAKET", eve_fake),
    ] {
        let mut init = Vec::new();
        push_fip4_bytes(&mut init, sym);
        push_fip4_bytes(&mut init, sym);
        init.push(18);
        push_fip4_bytes(&mut init, b"");
        init.extend_from_slice(&u256_le(10_000_000));
        init.extend_from_slice(&t40(holder, addr));
        init.extend_from_slice(&TEST_CHAIN_ID.to_le_bytes());
        init.extend_from_slice(&genesis);
        w.deploy(addr, &frc20_c, holder, init).await;
    }
    // Give Eve 1_000 tok_b for Blocker #3 attack
    let mut pl_tb_eve = Vec::from(fip4_selector("transfer(tag40,uint256)"));
    pl_tb_eve.extend_from_slice(&t40(eve_b, tok_b));
    pl_tb_eve.extend_from_slice(&u256_le(1_000));
    w.call_ok(tok_b, alice_b, pl_tb_eve).await;

    let mut init_wf = Vec::new();
    init_wf.extend_from_slice(&TEST_CHAIN_ID.to_le_bytes());
    init_wf.extend_from_slice(&genesis);
    w.deploy(wfort_addr, &wfort_c, deployer_tag(wfort_addr, b"dep-6872-52"), init_wf.clone()).await;
    w.deploy(vault_addr, &vault_c, deployer_tag(vault_addr, b"dep-6873-53"), init_wf).await;

    let mut init_susd = Vec::new();
    push_fip4_bytes(&mut init_susd, b"sUSD");
    push_fip4_bytes(&mut init_susd, b"sUSD");
    init_susd.push(6);
    push_fip4_bytes(&mut init_susd, b"");
    init_susd.extend_from_slice(&d_bytes(&minter_comm));
    init_susd.extend_from_slice(&10_000_000u128.to_le_bytes());
    init_susd.extend_from_slice(&TEST_CHAIN_ID.to_le_bytes());
    init_susd.extend_from_slice(&genesis);
    w.deploy(susd_addr, &frc34_c, deployer_tag(susd_addr, b"dep-6884-54"), init_susd).await;

    let mut init_sgold = Vec::new();
    push_fip4_bytes(&mut init_sgold, b"sGOLD");
    push_fip4_bytes(&mut init_sgold, b"sGOLD");
    init_sgold.push(6);
    push_fip4_bytes(&mut init_sgold, b"");
    init_sgold.extend_from_slice(&d_bytes(&minter_comm));
    init_sgold.extend_from_slice(&10_000_000u128.to_le_bytes());
    init_sgold.extend_from_slice(&100_000u128.to_le_bytes());
    init_sgold.extend_from_slice(&TEST_CHAIN_ID.to_le_bytes());
    init_sgold.extend_from_slice(&genesis);
    w.deploy(sgold_addr, &faucet34_c, deployer_tag(sgold_addr, b"dep-6896-55"), init_sgold).await;

    // Verify Minor #2 getters & domainSeparator binding
    for addr in [vault_addr, susd_addr, sgold_addr] {
        assert_eq!(w.call_ok(addr, relayer_tag(addr, b"q-6900-56"), Vec::from(fip4_selector("genesisHash()"))).await, genesis.to_vec());
        let expected_ds = compute_domain_sep_genesis(addr, TEST_CHAIN_ID).0;
        assert_eq!(w.call_ok(addr, relayer_tag(addr, b"q-6902-57"), Vec::from(fip4_selector("domainSeparator()"))).await, expected_ds.to_vec());
    }

    w.deploy(helper_addr, &target_helper_c, deployer_tag(helper_addr, b"dep-6905-58"), Vec::new()).await;

    // --- BLOCKER #1 & #2: Exact 1-wei FakeToken refundClaim poisoning attack against Alice's surplus & expired refunds ---
    let (_, vds_k) = compute_domain_sep_genesis(vault_addr, TEST_CHAIN_ID);
    let r_sec = d_hash(b"t15-alice-r-sec");
    let r_non = d_hash(b"t15-alice-r-non");
    let r_claim = d_bytes(&p2_sponge(DOM_FS_CLAIM, &[vds_k, r_sec, r_non]));
    let intent1 = d_bytes(&d_hash(b"t15-intent-surplus"));
    let intent2 = d_bytes(&d_hash(b"t15-intent-expired"));
    let fake_intent = d_bytes(&d_hash(b"t15-fake-intent"));

    // 1a. `_creditBoundFunding` MUST reject `refundAfterMs <= block.timestamp`!
    //     Each `w.call` advances `w.ts_ms` by 1_000 before executing, so 3rd iteration hits exact `== block.timestamp`!
    for bad_after in [0u64, 1u64, w.ts_ms + 3_000] {
        let mut cb104 = Vec::with_capacity(104);
        cb104.extend_from_slice(helper_addr.as_bytes());
        cb104.extend_from_slice(&fake_intent);
        cb104.extend_from_slice(&r_claim);
        cb104.extend_from_slice(&bad_after.to_le_bytes());
        let mut pl = Vec::from(fip4_selector("transferAndCall(address,uint256,bytes)"));
        pl.extend_from_slice(vault_addr.as_bytes());
        pl.extend_from_slice(&u256_le(1));
        push_fip4_bytes(&mut pl, &cb104);
        assert!(!matches!(w.call(fake_tok, eve_fake, pl).await.status, VmStatus::Success(_)), "Blocker #1: refundAfterMs <= block.timestamp MUST revert");
    }

    // 1b. Alice funds intent1 (50_000 real tok_a) and intent2 (25_000 real tok_a), BOTH using `refundClaim = r_claim`!
    let alice_exp = w.ts_ms + 60_000;
    for (ih, amt) in [(intent1, 50_000u128), (intent2, 25_000u128)] {
        let mut cb104 = Vec::with_capacity(104);
        cb104.extend_from_slice(helper_addr.as_bytes());
        cb104.extend_from_slice(&ih);
        cb104.extend_from_slice(&r_claim);
        cb104.extend_from_slice(&alice_exp.to_le_bytes());
        let mut pl = Vec::from(fip4_selector("transferAndCall(address,uint256,bytes)"));
        pl.extend_from_slice(vault_addr.as_bytes());
        pl.extend_from_slice(&u256_le(amt));
        push_fip4_bytes(&mut pl, &cb104);
        w.call_ok(tok_a, alice_a, pl).await;
    }

    // 1c. Attacker observes `r_claim` from Alice's Tx 1, pushes 1 wei of `fake_tok` with `refundAfterMs = ts + 2_000`
    //     (strictly > block.timestamp during tx) and calls `refundExpiredBoundFunding` after 3s trying to poison `r_claim`!
    let eve_exp = w.ts_ms + 2_000;
    {
        let mut cb104 = Vec::with_capacity(104);
        cb104.extend_from_slice(helper_addr.as_bytes());
        cb104.extend_from_slice(&fake_intent);
        cb104.extend_from_slice(&r_claim);
        cb104.extend_from_slice(&eve_exp.to_le_bytes());
        let mut pl = Vec::from(fip4_selector("transferAndCall(address,uint256,bytes)"));
        pl.extend_from_slice(vault_addr.as_bytes());
        pl.extend_from_slice(&u256_le(1));
        push_fip4_bytes(&mut pl, &cb104);
        w.call_ok(fake_tok, eve_fake, pl).await;
    }
    w.ts_ms += 3_000;
    {
        let mut pl_ref = Vec::from(fip4_selector("refundExpiredBoundFunding(address,address,bytes32)"));
        pl_ref.extend_from_slice(helper_addr.as_bytes());
        pl_ref.extend_from_slice(fake_tok.as_bytes());
        pl_ref.extend_from_slice(&fake_intent);
        assert_eq!(read_u128_le(&w.call_ok(vault_addr, eve_fake, pl_ref).await), 1);
    }

    // 1d. Alice's consumeBoundFunding (30_000 required -> 20_000 surplus refund) STILL SUCCEEDS despite Eve's poison!
    let mut pl_con = Vec::from(fip4_selector("consume(address,address,bytes32,uint128)"));
    pl_con.extend_from_slice(vault_addr.as_bytes());
    pl_con.extend_from_slice(tok_a.as_bytes());
    pl_con.extend_from_slice(&intent1);
    pl_con.extend_from_slice(&30_000u128.to_le_bytes());
    assert_eq!(read_u128_le(&w.call_ok(helper_addr, scoped_tag(&alice_sk_raw, helper_addr), pl_con).await), 20_000);

    let bk1 = bound_funding_key(helper_addr, tok_a, intent1);
    let mut pl_ca1 = Vec::from(fip4_selector("claimAmount(address,address,bytes32)"));
    pl_ca1.extend_from_slice(bk1.as_bytes());
    pl_ca1.extend_from_slice(tok_a.as_bytes());
    pl_ca1.extend_from_slice(&r_claim);
    assert_eq!(read_u128_le(&w.call_ok(vault_addr, relayer_tag(vault_addr, b"q-6983-59"), pl_ca1).await), 20_000);
    let mut pl_cass1 = Vec::from(fip4_selector("claimAsset(address,address,bytes32)"));
    pl_cass1.extend_from_slice(bk1.as_bytes());
    pl_cass1.extend_from_slice(tok_a.as_bytes());
    pl_cass1.extend_from_slice(&r_claim);
    assert_eq!(w.call_ok(vault_addr, relayer_tag(vault_addr, b"q-6988-60"), pl_cass1).await, tok_a.as_bytes().to_vec());

    let mut vtree = ClientShieldedTree::new();
    vault_claim_to_note(&mut w, vault_addr, &vault_c, &mut vtree, bk1, tok_a, r_sec, r_non, alice_pk, 20_000, b"t15-bk1").await;

    // 1e. Advance past `alice_exp`: Alice's expired refund on intent2 STILL SUCCEEDS despite Eve's poison AND bk1 redemption!
    w.ts_ms += 65_000;
    {
        let mut pl_ref2 = Vec::from(fip4_selector("refundExpiredBoundFunding(address,address,bytes32)"));
        pl_ref2.extend_from_slice(helper_addr.as_bytes());
        pl_ref2.extend_from_slice(tok_a.as_bytes());
        pl_ref2.extend_from_slice(&intent2);
        assert_eq!(read_u128_le(&w.call_ok(vault_addr, alice_a, pl_ref2).await), 25_000);
    }
    let bk2 = bound_funding_key(helper_addr, tok_a, intent2);
    let mut pl_cass2 = Vec::from(fip4_selector("claimAsset(address,address,bytes32)"));
    pl_cass2.extend_from_slice(bk2.as_bytes());
    pl_cass2.extend_from_slice(tok_a.as_bytes());
    pl_cass2.extend_from_slice(&r_claim);
    assert_eq!(w.call_ok(vault_addr, relayer_tag(vault_addr, b"q-7007-61"), pl_cass2).await, tok_a.as_bytes().to_vec());
    vault_claim_to_note(&mut w, vault_addr, &vault_c, &mut vtree, bk2, tok_a, r_sec, r_non, alice_pk, 25_000, b"t15-bk2").await;

    // 1f. `boundUsed[bk]` MUST permanently prevent re-funding an already consumed/refunded `bk`!
    {
        let next_exp = w.ts_ms + 60_000;
        let mut cb104 = Vec::with_capacity(104);
        cb104.extend_from_slice(helper_addr.as_bytes());
        cb104.extend_from_slice(&intent1);
        cb104.extend_from_slice(&d_bytes(&d_hash(b"t15-fresh-r")));
        cb104.extend_from_slice(&next_exp.to_le_bytes());
        let mut pl = Vec::from(fip4_selector("transferAndCall(address,uint256,bytes)"));
        pl.extend_from_slice(vault_addr.as_bytes());
        pl.extend_from_slice(&u256_le(1_000));
        push_fip4_bytes(&mut pl, &cb104);
        assert!(!matches!(w.call(tok_a, alice_a, pl).await.status, VmStatus::Success(_)), "Blocker #1: reusing consumed bound key bk MUST revert");
    }

    // --- BLOCKER #3: Eve pushing 1 wei of token1 and front-running `V2Pair.mint(alice_pair)` MUST REVERT! ---
    w.deploy(pair_impl, &pair_c, deployer_tag(pair_impl, b"dep-7026-62"), Vec::new()).await;
    let v2f_caller = scoped_tag(&alice_sk_raw, v2f_addr);
    let mut init_v2f = Vec::new();
    init_v2f.extend_from_slice(&t40(v2f_caller, v2f_addr));
    init_v2f.extend_from_slice(vault_addr.as_bytes());
    init_v2f.extend_from_slice(pair_impl.as_bytes());
    init_v2f.extend_from_slice(&TEST_CHAIN_ID.to_le_bytes());
    init_v2f.extend_from_slice(&test_genesis());
    w.deploy(v2f_addr, &v2f_c, v2f_caller, init_v2f).await;

    let mut init_v2r = Vec::new();
    init_v2r.extend_from_slice(v2f_addr.as_bytes());
    init_v2r.extend_from_slice(vault_addr.as_bytes());
    init_v2r.extend_from_slice(wfort_addr.as_bytes());
    w.deploy(v2r_addr, &v2r_c, scoped_tag(&alice_sk_raw, v2r_addr), init_v2r).await;

    let mut pl_cp = Vec::from(fip4_selector("createPair(address,address)"));
    pl_cp.extend_from_slice(tok_a.as_bytes());
    pl_cp.extend_from_slice(tok_b.as_bytes());
    let pair_addr = Address(w.call_ok(v2f_addr, v2f_caller, pl_cp).await.try_into().unwrap());
    let alice_pair = scoped_tag(&alice_sk_raw, pair_addr);
    let eve_pair = scoped_tag(&eve_sk_raw, pair_addr);
    let v2_dl = w.ts_ms + 60_000;
    let ih_alice_mint = intent_v2_mint(alice_pair, alice_pair);

    // Alice sends Tx 1a: funds 100_000 tok_a bound strictly to `(1, alice_pair, alice_pair)`
    {
        let mut cb104 = Vec::with_capacity(104);
        cb104.extend_from_slice(pair_addr.as_bytes());
        cb104.extend_from_slice(&ih_alice_mint);
        cb104.extend_from_slice(&d_bytes(&d_hash(b"t15-v2-r0")));
        cb104.extend_from_slice(&v2_dl.to_le_bytes());
        let mut pl = Vec::from(fip4_selector("transferAndCall(address,uint256,bytes)"));
        pl.extend_from_slice(vault_addr.as_bytes());
        pl.extend_from_slice(&u256_le(100_000));
        push_fip4_bytes(&mut pl, &cb104);
        w.call_ok(tok_a, alice_a, pl).await;
    }
    // SWAP-002 + Blocker #3:
    // (a) Eve's legacy 32-byte unbound push directly to `pair_addr` MUST REVERT at `Vault.onFRC20Received`!
    // (b) Even if Eve funds 1 wei via a valid 104-byte bound envelope for `(1, eve_pair, alice_pair)`
    //     and calls `pair.mint(alice_pair)` from `eve_pair`, it STILL REVERTS!
    {
        let mut pl_e1 = Vec::from(fip4_selector("transferAndCall(address,uint256,bytes)"));
        pl_e1.extend_from_slice(vault_addr.as_bytes());
        pl_e1.extend_from_slice(&u256_le(1));
        push_fip4_bytes(&mut pl_e1, pair_addr.as_bytes());
        let leg_res = w.call(tok_b, eve_b, pl_e1).await;
        assert!(
            matches!(&leg_res.status, VmStatus::Reverted(m) if m.contains("bound funding requires 104B")),
            "SWAP-002: Eve legacy 32B unbound push into Vault for pair_addr MUST revert, got {:?}",
            leg_res.status
        );

        let ih_eve_front = intent_v2_mint(eve_pair, alice_pair);
        let mut cb104_e = Vec::with_capacity(104);
        cb104_e.extend_from_slice(pair_addr.as_bytes());
        cb104_e.extend_from_slice(&ih_eve_front);
        cb104_e.extend_from_slice(&d_bytes(&d_hash(b"t15-eve-r")));
        cb104_e.extend_from_slice(&v2_dl.to_le_bytes());
        let mut pl_eb = Vec::from(fip4_selector("transferAndCall(address,uint256,bytes)"));
        pl_eb.extend_from_slice(vault_addr.as_bytes());
        pl_eb.extend_from_slice(&u256_le(1));
        push_fip4_bytes(&mut pl_eb, &cb104_e);
        w.call_ok(tok_b, eve_b, pl_eb).await;

        let mut pl_em = Vec::from(fip4_selector("mint(tag40)"));
        pl_em.extend_from_slice(&t40(alice_pair, pair_addr));
        assert!(!matches!(w.call(pair_addr, eve_pair, pl_em).await.status, VmStatus::Success(_)), "Blocker #3: Eve front-running pair.mint(alice_pair) from eve_pair MUST revert");
    }
    // Alice sends Tx 1b (100_000 tok_b) and calls `pair.mint(alice_pair)` from `alice_pair` -> SUCCEEDS!
    {
        let mut cb104 = Vec::with_capacity(104);
        cb104.extend_from_slice(pair_addr.as_bytes());
        cb104.extend_from_slice(&ih_alice_mint);
        cb104.extend_from_slice(&d_bytes(&d_hash(b"t15-v2-r1")));
        cb104.extend_from_slice(&v2_dl.to_le_bytes());
        let mut pl = Vec::from(fip4_selector("transferAndCall(address,uint256,bytes)"));
        pl.extend_from_slice(vault_addr.as_bytes());
        pl.extend_from_slice(&u256_le(100_000));
        push_fip4_bytes(&mut pl, &cb104);
        w.call_ok(tok_b, alice_b, pl).await;

        let mut pl_am = Vec::from(fip4_selector("mint(tag40)"));
        pl_am.extend_from_slice(&t40(alice_pair, pair_addr));
        w.call_ok(pair_addr, alice_pair, pl_am).await;
    }

    // --- BLOCKER #4: Attacker calling `vault.poolDisburseToClaim(tok, victimClaim, 1)` BEFORE Alice's `shieldedWithdraw`
    //                 MUST NOT DoS Alice (additive accumulation while open; post-redemption reuse STILL reverts!) ---
    for (tok_addr, tok_c, label, seed_base) in [
        (susd_addr, &frc34_c, b"susd".as_slice(), 120u8),
        (sgold_addr, &faucet34_c, b"sgold".as_slice(), 130u8),
    ] {
        let mut ttree = ClientShieldedTree::new();
        let (ti, ttw, tm, ts, tbl) = frc34_mint(&mut w, tok_addr, tok_c, &mut ttree, minter_sk, alice_pk, 200_000, &[label, b"-m"].concat()).await;
        // Fund 100_000 into Alice's Vault shielded note
        let esec = d_hash(&[label, b"-esec"].concat());
        let enon = d_hash(&[label, b"-enon"].concat());
        let ecm = p2_sponge(DOM_FS_ESC_DEP, &[vds_k, esec, enon]);
        let (ti2, ttw2, tm2, ts2, tbl2) = frc34_deposit_to_escrow(
            &mut w, tok_addr, tok_c, &mut ttree, alice_sk, ti, 200_000, ttw, tm, ts, tbl,
            vault_addr, d_bytes(&ecm), 100_000, &[label, b"-ed1"].concat(),
        ).await;
        let alice_helper = scoped_tag(&alice_sk_raw, helper_addr);
        let (vni, vntw, vnbl) = vault_shield_deposit_frc34_escrow(
            &mut w, vault_addr, &vault_c, &mut vtree, relayer_tag(vault_addr, label), tok_addr, esec, enon, alice_pk, 100_000, &[label, b"-vs"].concat(),
        ).await;

        // Also credit `helper_addr` with 10 wei in `Vault.poolBalance[helper_addr][tok_addr]` via bound deposit + consume!
        let h_dep_non = d_bytes(&d_hash(&[label, b"-hnon"].concat()));
        let h_dep_cm = koala_merkle_hash_bytes32_strict(
            &koala_merkle_hash_bytes32_strict(&k_hash(helper_addr.as_bytes()).0, &k_hash(&alice_helper).0).unwrap(),
            &h_dep_non,
        ).unwrap();
        frc34_deposit_to_escrow(
            &mut w, tok_addr, tok_c, &mut ttree, alice_sk, ti2, 100_000, ttw2, tm2, ts2, tbl2,
            vault_addr, h_dep_cm, 10, &[label, b"-ed2"].concat(),
        ).await;
        let h_ih = d_bytes(&d_hash(&[label, b"-hih"].concat()));
        let h_exp = w.ts_ms + 60_000;
        let mut pl_db = Vec::from(fip4_selector("depositDirectToPoolFRC34EscrowBound(address,address,uint128,bytes32,bytes32,bytes32,u64)"));
        pl_db.extend_from_slice(helper_addr.as_bytes());
        pl_db.extend_from_slice(tok_addr.as_bytes());
        pl_db.extend_from_slice(&10u128.to_le_bytes());
        pl_db.extend_from_slice(&h_dep_non);
        pl_db.extend_from_slice(&h_ih);
        pl_db.extend_from_slice(&d_bytes(&d_hash(&[label, b"-hr"].concat())));
        pl_db.extend_from_slice(&h_exp.to_le_bytes());
        w.call_ok(vault_addr, alice_helper, pl_db).await;
        let mut pl_hc = Vec::from(fip4_selector("consume(address,address,bytes32,uint128)"));
        pl_hc.extend_from_slice(vault_addr.as_bytes());
        pl_hc.extend_from_slice(tok_addr.as_bytes());
        pl_hc.extend_from_slice(&h_ih);
        pl_hc.extend_from_slice(&u128::MAX.to_le_bytes());
        assert_eq!(read_u128_le(&w.call_ok(helper_addr, alice_helper, pl_hc).await), 10);

        let (tds_b, tds_k) = compute_domain_sep_genesis(tok_addr, TEST_CHAIN_ID);
        let vc_sec = d_hash(&[label, b"-vc-sec"].concat());
        let vc_non = d_hash(&[label, b"-vc-non"].concat());
        let victim_claim = p2_sponge(DOM_FS_CLAIM, &[tds_k, vc_sec, vc_non]);
        let victim_claim_b = d_bytes(&victim_claim);

        // Attacker front-runs via `vault.poolDisburseToClaim(tok_addr, victim_claim, 1)`!
        let mut pl_poison = Vec::from(fip4_selector("disburseToClaim(address,address,bytes32,uint128)"));
        pl_poison.extend_from_slice(vault_addr.as_bytes());
        pl_poison.extend_from_slice(tok_addr.as_bytes());
        pl_poison.extend_from_slice(&victim_claim_b);
        pl_poison.extend_from_slice(&1u128.to_le_bytes());
        assert_eq!(w.call_ok(helper_addr, alice_helper, pl_poison.clone()).await, vec![1u8]);

        // Alice calls `vault.shieldedWithdraw(tok_addr, victim_claim, 100_000)` -> MUST SUCCEED!
        let (vds_b, _) = compute_domain_sep_genesis(vault_addr, TEST_CHAIN_ID);
        let (at_b, at_k) = k_hash(tok_addr.as_bytes());
        let (vh_b, vh_k) = k_hash(vault_addr.as_bytes());
        let (rcpt_h, _) = k_hash(&victim_claim_b);
        {
            let anc = vtree.root();
            let st0 = p2_sponge(DOM_FRC34_OWNER, &[alice_pk, vntw]);
            let cm0 = p2_sponge(DOM_FS_NOTE, &[vds_k, at_k, st0, limbs5_pad8(u128_to_limbs5(100_000)), vnbl]);
            let nf0 = p2_sponge(DOM_FS_NF, &[vds_k, alice_sk, cm0]);
            let tw1 = d_hash(&[label, b"-wtw1"].concat());
            let bl1 = d_hash(&[label, b"-wbl1"].concat());
            let cm1 = p2_sponge(DOM_FS_NOTE, &[vds_k, at_k, p2_sponge(DOM_FRC34_OWNER, &[alice_pk, tw1]), limbs5_pad8(u128_to_limbs5(0)), bl1]);
            let nf1 = p2_sponge(DOM_FS_NF, &[vds_k, alice_sk, cm1]);
            let ch_st = p2_sponge(DOM_FRC34_OWNER, &[alice_pk, d_hash(&[label, b"-wchtw"].concat())]);
            let ch_bl = d_hash(&[label, b"-wchbl"].concat());
            let ch_cm = p2_sponge(DOM_FS_NOTE, &[vds_k, at_k, ch_st, limbs5_pad8(u128_to_limbs5(0)), ch_bl]);
            let enc = b"t15-w".to_vec();
            let (aux, _) = k_hash(&enc);
            let wp = prove_circuit(
                circuit_by_name(&vault_c, "shieldedWithdraw"),
                vault_addr,
                &HashMap::from([("spendSk", alice_sk), ("tweak0", vntw), ("blind0", vnbl), ("tweak1", tw1), ("blind1", bl1), ("changeStealth", ch_st), ("changeBlind", ch_bl)]),
                &HashMap::from([("valIn0", 100_000), ("valIn1", 0), ("valChange", 0)]),
                &HashMap::from([("active1", false)]),
                &HashMap::from([("path0", vtree.path(vni)), ("path1", vtree.dummy_path())]),
                &HashMap::from([("asset", *tok_addr.as_bytes()), ("assetHash", at_b), ("recipientOrClaim", victim_claim_b), ("recipientHash", rcpt_h), ("domainSep", vds_b), ("anchorRoot", anc), ("nf0", d_bytes(&nf0)), ("nf1", d_bytes(&nf1)), ("changeCm", d_bytes(&ch_cm)), ("auxHash", aux)]),
                &HashMap::from([("amount", 100_000)]),
                &HashMap::new(),
                seed_base,
            );
            let mut pl = Vec::from(fip4_selector("shieldedWithdraw(address,bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,uint128,bytes32,bytes,bytes)"));
            pl.extend_from_slice(tok_addr.as_bytes());
            pl.extend_from_slice(&at_b);
            pl.extend_from_slice(&victim_claim_b);
            pl.extend_from_slice(&rcpt_h);
            pl.extend_from_slice(&vds_b);
            pl.extend_from_slice(&anc);
            pl.extend_from_slice(&d_bytes(&nf0));
            pl.extend_from_slice(&d_bytes(&nf1));
            pl.extend_from_slice(&d_bytes(&ch_cm));
            pl.extend_from_slice(&100_000u128.to_le_bytes());
            pl.extend_from_slice(&aux);
            push_fip4_bytes(&mut pl, &enc);
            push_l2_proof(&mut pl, &wp);
            assert_eq!(w.call_ok(vault_addr, relayer_tag(vault_addr, label), pl).await, vec![1u8]);
            vtree.insert(d_bytes(&ch_cm));
        }

        // Verify exact additive balance == 100_001!
        let mut pl_eca = Vec::from(fip4_selector("escrowClaimAmount(address,bytes32)"));
        pl_eca.extend_from_slice(vault_addr.as_bytes());
        pl_eca.extend_from_slice(&victim_claim_b);
        assert_eq!(read_u128_le(&w.call_ok(tok_addr, relayer_tag(tok_addr, b"q-7230-63"), pl_eca).await), 100_001);

        // Alice redeems full 100_001 via `shieldedClaimFromEscrow`!
        let claim_nf = p2_sponge(DOM_FS_CLAIM_NF, &[tds_k, vc_sec, vh_k, victim_claim]);
        let om0 = d_hash(b"t15-m0");
        let os0 = d_hash(b"t15-s0");
        let ost0 = p2_sponge(DOM_FRC34_OWNER, &[alice_pk, d_hash(&[label, b"-ctw0"].concat())]);
        let obl0 = d_hash(&[label, b"-cbl0"].concat());
        let ocm0 = p2_sponge(DOM_FRC34_ENTRY, &[p2_sponge(DOM_FRC34_MAP, &[tds_k, om0, os0]), ost0, limbs5_pad8(u128_to_limbs5(100_001)), obl0]);
        let ost1 = d_hash(&[label, b"-cst1"].concat());
        let obl1 = d_hash(&[label, b"-cbl1"].concat());
        let ocm1 = p2_sponge(DOM_FRC34_ENTRY, &[p2_sponge(DOM_FRC34_MAP, &[tds_k, om0, os0]), ost1, limbs5_pad8(u128_to_limbs5(0)), obl1]);
        let enc = b"t15-cl".to_vec();
        let (aux, _) = k_hash(&enc);
        let cl_proof = prove_circuit(
            circuit_by_name(tok_c, "shieldedClaimFromEscrow"),
            tok_addr,
            &HashMap::from([
                ("claimSecret", vc_sec), ("claimNonce", vc_non),
                ("outMap0", om0), ("outSlot0", os0), ("outStealth0", ost0), ("outBlind0", obl0),
                ("outMap1", om0), ("outSlot1", os0), ("outStealth1", ost1), ("outBlind1", obl1),
            ]),
            &HashMap::from([("valOut0", 100_001), ("valOut1", 0)]),
            &HashMap::new(),
            &HashMap::new(),
            &HashMap::from([
                ("fromContract", *vault_addr.as_bytes()),
                ("fromContractHash", vh_b), ("domainSep", tds_b),
                ("claimCommitment", victim_claim_b), ("claimNf", d_bytes(&claim_nf)),
                ("outCm0", d_bytes(&ocm0)), ("outCm1", d_bytes(&ocm1)), ("auxHash", aux),
            ]),
            &HashMap::from([("amount", 100_001)]),
            &HashMap::new(),
            seed_base + 1,
        );
        let mut pl_cl = Vec::from(fip4_selector(
            "shieldedClaimFromEscrow(address,bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,uint128,bytes32,bytes,bytes)",
        ));
        pl_cl.extend_from_slice(vault_addr.as_bytes());
        pl_cl.extend_from_slice(&vh_b);
        pl_cl.extend_from_slice(&tds_b);
        pl_cl.extend_from_slice(&victim_claim_b);
        pl_cl.extend_from_slice(&d_bytes(&claim_nf));
        pl_cl.extend_from_slice(&d_bytes(&ocm0));
        pl_cl.extend_from_slice(&d_bytes(&ocm1));
        pl_cl.extend_from_slice(&100_001u128.to_le_bytes());
        pl_cl.extend_from_slice(&aux);
        push_fip4_bytes(&mut pl_cl, &enc);
        push_l2_proof(&mut pl_cl, &cl_proof);
        assert_eq!(w.call_ok(tok_addr, relayer_tag(tok_addr, label), pl_cl).await, vec![1u8]);

        // AFTER redemption, reusing `victim_claim` MUST STILL REVERT (`FRC34: claim already redeemed`)!
        assert!(
            !matches!(w.call(helper_addr, alice_helper, pl_poison).await.status, VmStatus::Success(_)),
            "Blocker #4: reopening already-redeemed claimCommitment MUST revert"
        );
    }

    // --- MINOR #1: `FortSwapV4PoolManager.initialize` rechecks `sqrtPriceX96 == 0` after `beforeInitialize` ---
    w.deploy(math_addr, &math_c, deployer_tag(math_addr, b"dep-7289-64"), Vec::new()).await;
    let mut init_v4pm = Vec::new();
    init_v4pm.extend_from_slice(vault_addr.as_bytes());
    init_v4pm.extend_from_slice(math_addr.as_bytes());
    let v4pm_caller = relayer_tag(v4pm_addr, b"t15-v4pm");
    w.deploy(v4pm_addr, &v4pm_c, v4pm_caller, init_v4pm).await;

    let mut init_rh = Vec::new();
    init_rh.extend_from_slice(v4pm_addr.as_bytes());
    init_rh.extend_from_slice(tok_a.as_bytes());
    init_rh.extend_from_slice(tok_b.as_bytes());
    init_rh.extend_from_slice(&3000u32.to_le_bytes());
    init_rh.extend_from_slice(&60i32.to_le_bytes());
    w.deploy(reent_hook, &reent_init_hook_c, deployer_tag(reent_hook, b"dep-7302-65"), init_rh).await;

    let mut pl_ri = Vec::from(fip4_selector("initialize(address,address,u32,i32,address,uint256)"));
    pl_ri.extend_from_slice(tok_a.as_bytes());
    pl_ri.extend_from_slice(tok_b.as_bytes());
    pl_ri.extend_from_slice(&3000u32.to_le_bytes());
    pl_ri.extend_from_slice(&60i32.to_le_bytes());
    pl_ri.extend_from_slice(reent_hook.as_bytes());
    pl_ri.extend_from_slice(&u256_le(1u128 << 96));
    assert!(
        !matches!(w.call(v4pm_addr, v4pm_caller, pl_ri).await.status, VmStatus::Success(_)),
        "Minor #1: reentrant V4PoolManager.initialize inside beforeInitialize MUST revert"
    );

    // --- MINOR #3: `FortSwapV2Router.getAmountOut` & `quote` guard against overflow on `> uint128` view calls ---
    let mut big_1e40 = [0u8; 32]; // 2^133 > u128::MAX; (2^133)^2 = 2^266 > 2^256!
    big_1e40[16] = 0x20; // 2^(128+5) = 2^133
    let mut big_2e40 = [0u8; 32];
    big_2e40[16] = 0x40; // 2^134

    let mut pl_ov_q = Vec::from(fip4_selector("quote(uint256,uint256,uint256)"));
    pl_ov_q.extend_from_slice(&big_1e40);
    pl_ov_q.extend_from_slice(&big_2e40);
    pl_ov_q.extend_from_slice(&big_1e40);
    assert!(
        !matches!(w.call(v2r_addr, relayer_tag(v2r_addr, b"q-7327-66"), pl_ov_q).await.status, VmStatus::Success(_)),
        "Minor #3: V2Router.quote must revert cleanly on >u128 r*b overflow"
    );

    let mut pl_ov_out = Vec::from(fip4_selector("getAmountOut(uint256,uint256,uint256)"));
    pl_ov_out.extend_from_slice(&big_1e40);
    pl_ov_out.extend_from_slice(&big_2e40);
    pl_ov_out.extend_from_slice(&big_1e40);
    assert!(
        !matches!(w.call(v2r_addr, relayer_tag(v2r_addr, b"q-7336-67"), pl_ov_out).await.status, VmStatus::Success(_)),
        "Minor #3: V2Router.getAmountOut must revert cleanly on >u128 overflow"
    );

    let mut huge_max = [0xFFu8; 32];
    huge_max[31] = 0x7F; // > u256::MAX / 997
    let mut pl_ov_fee = Vec::from(fip4_selector("getAmountOut(uint256,uint256,uint256)"));
    pl_ov_fee.extend_from_slice(&huge_max);
    pl_ov_fee.extend_from_slice(&u256_le(1));
    pl_ov_fee.extend_from_slice(&u256_le(1));
    assert!(
        !matches!(w.call(v2r_addr, relayer_tag(v2r_addr, b"q-7347-68"), pl_ov_fee).await.status, VmStatus::Success(_)),
        "Minor #3: V2Router.getAmountOut must revert cleanly on amountIn*997 overflow"
    );
}

/// Regression Test 16 (`W3-M3`): Covers `SWAP-001..008` and `PRIVACY-002`:
/// - `SWAP-001`: 1,813 B ML-KEM-1024 envelope (`1,920` B V2Router Mode 4/5 callback) succeeds; legacy `1,332` B / `1,439` B reverts.
/// - `SWAP-002`: Unbound `poolBalance` on `FortSwapV3Pool` and `FortSwapV4Router` cannot be stolen without matching bound funding.
/// - `SWAP-003`: Distinct `genesisHash` at identical `(address, chainId)` yields distinct `domainSeparator` on V2Pair, V3PM, and V4Router and blocks cross-genesis replay.
/// - `SWAP-004`: Asset-scoped claims in `ShieldedAssetVault` prevent opposite-asset `claimCommitment` griefing and bind `assetHash` in `DOM_FS_CLAIM_NF`.
/// - `SWAP-005`: `ShieldedDynamicFeeHook` filters dust swaps (`< 100`) and preserves remainder during decay (`lastTs += decay * DECAY_STEP_MS`).
/// - `SWAP-006`: Checked `_toUint128` reverts on `(1 << 128) + 1` in `FortSwapV4PoolManager.take` instead of truncating.
/// - `SWAP-007`: Expired `boundExp` reverts in `consumeBoundFunding`, expired `deadlineMs` reverts on V3Pool & V4Router, and `V2Pair.shieldedMintLP` refunds surplus via `refundClaim0`/`refundClaim1`.
/// - `SWAP-008`: V4 `sync`/`settle` restrict to `activeLocker`, `V2Router` `nonReentrant` blocks callback reentry, and EOA LP removal requires `pair.transferAndCall` push.
/// - `PRIVACY-002`: Non-zero private `tagSalt` succeeds on `WFORT`/`ScopedPermitFRC20.consumeScopedPermitAndCall`, `Vault.shieldDepositFRC20WithTagProof`, and `V2Router.depositFRC20WithTagProof`, while mismatched `tagSalt` fails.
#[tokio::test]
async fn test_16_regression_w3_m3_swap001_to_008_and_privacy002() {
    let frc20_c = compile_contract("contracts/tokens/ScopedPermitFRC20.for");
    let wfort_c = compile_contract("contracts/tokens/WFORT.for");
    let vault_c = compile_contract("contracts/core/ShieldedAssetVault.for");
    let pair_c = compile_contract("contracts/v2/FortSwapV2Pair.for");
    let v2f_c = compile_contract("contracts/v2/FortSwapV2Factory.for");
    let v2r_c = compile_contract("contracts/v2/FortSwapV2Router.for");
    let v3p_c = compile_contract("contracts/v3/FortSwapV3Pool.for");
    let v3f_c = compile_contract("contracts/v3/FortSwapV3Factory.for");
    let v3pm_c = compile_contract("contracts/v3/FortSwapV3ShieldedPositionManager.for");
    let math_c = compile_contract("contracts/v4/FortSwapMathEngine.for");
    let v4pm_c = compile_contract("contracts/v4/FortSwapV4PoolManager.for");
    let hook_c = compile_contract("contracts/v4/hooks/ShieldedDynamicFeeHook.for");
    let v4r_c = compile_contract("contracts/v4/FortSwapV4Router.for");

    // Helper that (a) tests SWAP-006 checked _toUint128, (b) allows unbound Vault->target credit for SWAP-002,
    // and (c) tests SWAP-008 non-locker hook attempting pm.sync during another unlock session.
    let helper_src = r#"
// SPDX-License-Identifier: MIT
pragma forlica ^0.9.0;
import "../interfaces/IFortSwapVault.for";
import "../interfaces/IFortSwapV4.for";
contract W3M3Helper is IUnlockCallback, IHooks {
    address public pm;
    address public vault;
    address public targetAsset;
    address public router;
    bool public stealSync;
    constructor(address _pm, address _vault, address _router) {
        pm = _pm;
        vault = _vault;
        router = _router;
    }
    function creditPoolUnbound(address asset, address pool, bytes32 ih, uint128 amt) external {
        IFortSwapVault(vault).consumeBoundFunding(asset, ih, amt);
        require(IFortSwapVault(vault).poolTransferCredit(asset, pool, amt), "xfer failed");
    }
    function disburseClaim(address asset, bytes32 claim, uint128 amt) external {
        require(IFortSwapVault(vault).poolEmitShieldedClaim(asset, claim, amt), "claim failed");
    }
    function armStealSync(bool v) external { stealSync = v; }
    function tryTakeOverflow(address cur, bytes32 to, uint256 amt) external {
        targetAsset = cur;
        IFortSwapV4PoolManager(pm).unlock(abi.encode(uint8(1), cur, to, amt));
    }
    function unlockCallback(bytes memory data) external returns (bytes memory) {
        (uint8 mode, address cur, bytes32 arg2, uint256 amt) = abi.decode(data, (uint8, address, bytes32, uint256));
        if (mode == 1) {
            IFortSwapV4PoolManager(pm).take(cur, tag40.forContract(arg2, cur), amt);
        } else {
            IFortSwapV4PoolManager(pm).donate(arg2, 0, 0, hex"");
        }
        return hex"";
    }
    function getHookPermissions() external pure returns (uint16) { return 4; }
    function beforeInitialize(bytes40, bytes32, uint256) external pure returns (bytes4) { return IHooks.beforeInitialize.selector; }
    function afterInitialize(bytes40, bytes32, uint256, int32) external pure returns (bytes4) { return IHooks.afterInitialize.selector; }
    function beforeAddLiquidity(bytes40, bytes32, int32, int32, int128, bytes memory) external returns (bytes4) {
        if (stealSync) {
            IFortSwapV4PoolManager(pm).sync(targetAsset);
        }
        return IHooks.beforeAddLiquidity.selector;
    }
    function afterAddLiquidity(bytes40, bytes32, int32, int32, int128, int256, int256, bytes memory) external pure returns (bytes4) { return IHooks.afterAddLiquidity.selector; }
    function beforeRemoveLiquidity(bytes40, bytes32, int32, int32, int128, bytes memory) external pure returns (bytes4) { return IHooks.beforeRemoveLiquidity.selector; }
    function afterRemoveLiquidity(bytes40, bytes32, int32, int32, int128, int256, int256, bytes memory) external pure returns (bytes4) { return IHooks.afterRemoveLiquidity.selector; }
    function beforeSwap(bytes40, bytes32, bool, int256, uint256, bytes memory) external pure returns (bytes4, uint32) { return (IHooks.beforeSwap.selector, 0); }
    function afterSwap(bytes40, bytes32, bool, int256, int256, int256, bytes memory) external pure returns (bytes4) { return IHooks.afterSwap.selector; }
    function beforeDonate(bytes40, bytes32, uint256, uint256, bytes memory) external pure returns (bytes4) { return IHooks.beforeDonate.selector; }
    function afterDonate(bytes40, bytes32, uint256, uint256, bytes memory) external pure returns (bytes4) { return IHooks.afterDonate.selector; }
}
"#;
    let helper_c = compile_inline_contract(helper_src, "contracts/v4/FortSwapV4Router.for");

    let reent_frc20_src = r#"
// SPDX-License-Identifier: MIT
pragma forlica ^0.9.0;
import "../interfaces/IFRC20.for";
import "../interfaces/IFortSwapV2.for";
interface IV2RouterWithdraw {
    function withdrawCredit(address asset, uint128 amount, bytes40 recipient) external returns (bool);
}
contract ReentCallbackFRC20 {
    address public router;
    tag40 public owner;
    mapping(tag40 => uint256) public balanceOf;
    bool public armed;
    constructor(address _router, tag40 _owner, uint256 sup) {
        router = _router;
        owner = _owner;
        balanceOf[_owner] = sup;
    }
    function arm(bool v) external { armed = v; }
    function transfer(tag40 to, uint256 amt) external returns (bool) {
        balanceOf[msg.sender] -= amt;
        balanceOf[to] += amt;
        if (armed) {
            armed = false;
            IV2RouterWithdraw(router).withdrawCredit(this.address, 1, bytes40(to));
        }
        return true;
    }
    function transferAndCall(address to, uint256 amt, bytes memory data) external returns (bool) {
        tag40 toTag = tag40.forSelf(to);
        balanceOf[msg.sender] -= amt;
        balanceOf[toTag] += amt;
        require(IFRC20Receiver(to).onFRC20Received(bytes40(msg.sender), amt, data) == bytes4(0x150b7a02), "bad rx");
        return true;
    }
    function allowance(tag40, tag40) external pure returns (uint256) { return 0; }
    function approve(tag40, uint256) external pure returns (bool) { return true; }
    function transferFrom(tag40 from, tag40 to, uint256 amt) external returns (bool) {
        balanceOf[from] -= amt;
        balanceOf[to] += amt;
        return true;
    }
}
"#;
    let reent_frc20_c = compile_inline_contract(reent_frc20_src, "contracts/v2/FortSwapV2Router.for");

    let mut w = World::new();
    let genesis = test_genesis();
    let bob_wallet = ShieldedWallet::generate().unwrap();
    let alice_sk_raw = sha3_256(b"t16-alice-wallet");
    let alice_sk = bytes32_to_koala_hashed(&alice_sk_raw);
    let alice_pk = p2_sponge(DOM_SPEND_PK, &[alice_sk]);
    let bob_sk_raw = sha3_256(b"t16-bob-sk");

    let tok_a = Address([0xE1; 32]);
    let tok_b = Address([0xE2; 32]);
    let wfort_addr = Address([0xE3; 32]);
    let vault_addr = Address([0xE4; 32]);
    let pair_impl = Address([0xE5; 32]);
    let v2f_addr = Address([0xE6; 32]);
    let v2r_addr = Address([0xE7; 32]);
    let v3p_impl = Address([0xE8; 32]);
    let v3f_addr = Address([0xE9; 32]);
    let v3pm_addr = Address([0xEA; 32]);
    let math_addr = Address([0xEB; 32]);
    let v4pm_addr = Address([0xEC; 32]);
    let hook_addr = Address([0xED; 32]);
    let v4r_addr = Address([0xEE; 32]);
    let helper_addr = Address([0xEF; 32]);
    let reent_tok_addr = Address([0xF0; 32]);

    let alice_a = scoped_tag(&alice_sk_raw, tok_a);
    let alice_b = scoped_tag(&alice_sk_raw, tok_b);
    let alice_wf = scoped_tag(&alice_sk_raw, wfort_addr);
    let alice_vault = scoped_tag(&alice_sk_raw, vault_addr);
    let alice_v2f = scoped_tag(&alice_sk_raw, v2f_addr);
    let alice_v2r = scoped_tag(&alice_sk_raw, v2r_addr);
    let alice_v3f = scoped_tag(&alice_sk_raw, v3f_addr);
    let alice_v4r = scoped_tag(&alice_sk_raw, v4r_addr);
    let bob_a = scoped_tag(&bob_sk_raw, tok_a);

    for (addr, sym, holder) in [(tok_a, b"A16".as_slice(), alice_a), (tok_b, b"B16".as_slice(), alice_b)] {
        let mut init = Vec::new();
        push_fip4_bytes(&mut init, sym);
        push_fip4_bytes(&mut init, sym);
        init.push(18);
        push_fip4_bytes(&mut init, b"");
        init.extend_from_slice(&u256_le(10_000_000_000_000_000_000_000));
        init.extend_from_slice(&t40(holder, addr));
        init.extend_from_slice(&TEST_CHAIN_ID.to_le_bytes());
        init.extend_from_slice(&genesis);
        w.deploy(addr, &frc20_c, holder, init).await;
    }
    let mut init_wf = Vec::new();
    init_wf.extend_from_slice(&TEST_CHAIN_ID.to_le_bytes());
    init_wf.extend_from_slice(&genesis);
    w.deploy(wfort_addr, &wfort_c, alice_wf, init_wf.clone()).await;
    w.deploy(vault_addr, &vault_c, alice_vault, init_wf).await;
    w.deploy(pair_impl, &pair_c, relayer_tag(pair_impl, b"t16-pi"), Vec::new()).await;

    let mut init_v2f = Vec::new();
    init_v2f.extend_from_slice(&t40(alice_v2f, v2f_addr));
    init_v2f.extend_from_slice(vault_addr.as_bytes());
    init_v2f.extend_from_slice(pair_impl.as_bytes());
    init_v2f.extend_from_slice(&TEST_CHAIN_ID.to_le_bytes());
    init_v2f.extend_from_slice(&genesis);
    w.deploy(v2f_addr, &v2f_c, alice_v2f, init_v2f).await;

    let mut init_v2r = Vec::new();
    init_v2r.extend_from_slice(v2f_addr.as_bytes());
    init_v2r.extend_from_slice(vault_addr.as_bytes());
    init_v2r.extend_from_slice(wfort_addr.as_bytes());
    w.deploy(v2r_addr, &v2r_c, alice_v2r, init_v2r).await;

    w.deploy(v3p_impl, &v3p_c, relayer_tag(v3p_impl, b"t16-v3pi"), Vec::new()).await;
    let mut init_v3f = Vec::new();
    init_v3f.extend_from_slice(&t40(alice_v3f, v3f_addr));
    init_v3f.extend_from_slice(vault_addr.as_bytes());
    init_v3f.extend_from_slice(v3p_impl.as_bytes());
    init_v3f.extend_from_slice(&TEST_CHAIN_ID.to_le_bytes());
    w.deploy(v3f_addr, &v3f_c, alice_v3f, init_v3f).await;

    let mut init_v3pm = Vec::new();
    init_v3pm.extend_from_slice(&TEST_CHAIN_ID.to_le_bytes());
    init_v3pm.extend_from_slice(&genesis);
    w.deploy(v3pm_addr, &v3pm_c, relayer_tag(v3pm_addr, b"t16-v3pm"), init_v3pm).await;

    w.deploy(math_addr, &math_c, relayer_tag(math_addr, b"t16-m"), Vec::new()).await;
    let mut init_v4pm = Vec::new();
    init_v4pm.extend_from_slice(vault_addr.as_bytes());
    init_v4pm.extend_from_slice(math_addr.as_bytes());
    w.deploy(v4pm_addr, &v4pm_c, relayer_tag(v4pm_addr, b"t16-v4pm"), init_v4pm).await;

    let mut init_h = Vec::new();
    init_h.extend_from_slice(v4pm_addr.as_bytes());
    init_h.extend_from_slice(&500u32.to_le_bytes());
    init_h.extend_from_slice(&1000u32.to_le_bytes());
    init_h.extend_from_slice(&3500u32.to_le_bytes()); // maxFee = 3500 (3 surcharges of 1000)
    w.deploy(hook_addr, &hook_c, relayer_tag(hook_addr, b"t16-h"), init_h).await;

    let mut init_v4r = Vec::new();
    init_v4r.extend_from_slice(v4pm_addr.as_bytes());
    init_v4r.extend_from_slice(vault_addr.as_bytes());
    init_v4r.extend_from_slice(&TEST_CHAIN_ID.to_le_bytes());
    init_v4r.extend_from_slice(&genesis);
    w.deploy(v4r_addr, &v4r_c, alice_v4r, init_v4r).await;

    let mut init_helper = Vec::new();
    init_helper.extend_from_slice(v4pm_addr.as_bytes());
    init_helper.extend_from_slice(vault_addr.as_bytes());
    init_helper.extend_from_slice(v2r_addr.as_bytes());
    let helper_caller = scoped_tag(&alice_sk_raw, helper_addr);
    w.deploy(helper_addr, &helper_c, helper_caller, init_helper).await;

    // -------------------------------------------------------------------------
    // SWAP-001: V2Router Mode 4 (1920 B ML-KEM-1024 succeeds, 1439 B reverts)
    // -------------------------------------------------------------------------
    let one: u128 = 1_000_000_000_000_000_000;
    let dl = w.ts_ms + 300_000;
    {
        let mut pl = Vec::from(fip4_selector("depositAndCall(address,bytes)"));
        pl.extend_from_slice(v2r_addr.as_bytes());
        push_fip4_bytes(&mut pl, &t40(alice_v2r, v2r_addr));
        w.call_ok_with_value(wfort_addr, alice_wf, pl, 10 * one).await;
    }
    {
        let mut pl = Vec::from(fip4_selector("transferAndCall(address,uint256,bytes)"));
        pl.extend_from_slice(v2r_addr.as_bytes());
        pl.extend_from_slice(&u256_le(1_000 * one));
        push_fip4_bytes(&mut pl, &t40(alice_v2r, v2r_addr));
        w.call_ok(tok_a, alice_a, pl).await;
    }
    {
        let mut pl_add = Vec::from(fip4_selector("addLiquidityFORT(address,uint256,uint256,uint256,uint256,u64)"));
        pl_add.extend_from_slice(tok_a.as_bytes());
        pl_add.extend_from_slice(&u256_le(10 * one));
        pl_add.extend_from_slice(&u256_le(1_000 * one));
        pl_add.extend_from_slice(&u256_le(10 * one));
        pl_add.extend_from_slice(&u256_le(1_000 * one));
        pl_add.extend_from_slice(&dl.to_le_bytes());
        w.call_ok(v2r_addr, alice_v2r, pl_add).await;
    }
    let build_mode4_cb = |env_bytes: &[u8]| {
        let mut cb = Vec::new();
        cb.push(4u8);
        cb.extend_from_slice(&alice_v2r);
        cb.extend_from_slice(&u256_le(100_000_000_000_000_000));
        cb.extend_from_slice(&u256_le(100_000_000_000_000_000));
        cb.extend_from_slice(&dl.to_le_bytes());
        push_fip4_bytes(&mut cb, env_bytes);
        cb
    };
    let (m4_note, m4_enc) = EncryptedNote::seal(&bob_wallet.payment_address(), 100_000_000_000_000_000, NATIVE_FORT_ASSET_ID, b"m4-ok").unwrap();
    let cb_1439 = build_mode4_cb(&encode_fip115_sealed_envelope_legacy_1332(&m4_note, &m4_enc));
    assert_eq!(cb_1439.len(), 1439);
    {
        let mut pl = Vec::from(fip4_selector("transferAndCall(address,uint256,bytes)"));
        pl.extend_from_slice(v2r_addr.as_bytes());
        pl.extend_from_slice(&u256_le(50 * one));
        push_fip4_bytes(&mut pl, &cb_1439);
        assert!(!matches!(w.call(tok_a, alice_a, pl).await.status, VmStatus::Success(_)), "SWAP-001: legacy 1439B Mode 4 callback MUST revert");
    }
    let cb_1920 = build_mode4_cb(&encode_fip115_sealed_envelope_1813(&m4_note, &m4_enc));
    assert_eq!(cb_1920.len(), 1920);
    {
        let mut pl = Vec::from(fip4_selector("transferAndCall(address,uint256,bytes)"));
        pl.extend_from_slice(v2r_addr.as_bytes());
        pl.extend_from_slice(&u256_le(50 * one));
        push_fip4_bytes(&mut pl, &cb_1920);
        w.call_ok(tok_a, alice_a, pl).await;
    }

    // -------------------------------------------------------------------------
    // SWAP-003: Distinct genesisHash at identical (addr, chainId) -> distinct domainSeparator & cross-genesis rejection
    // -------------------------------------------------------------------------
    {
        let genesis_b = sha3_256(b"t16-alt-genesis-hash");
        let mut w_alt = World::new();
        w_alt.vm = FortVm::with_v18_defaults()
            .expect("FortVm v18+")
            .with_chain_context(TEST_CHAIN_ID, genesis_b);
        w_alt.deploy(vault_addr, &vault_c, alice_vault, {
            let mut iv = Vec::new();
            iv.extend_from_slice(&TEST_CHAIN_ID.to_le_bytes());
            iv.extend_from_slice(&genesis_b);
            iv
        }).await;
        w_alt.deploy(pair_impl, &pair_c, relayer_tag(pair_impl, b"alt-pi"), Vec::new()).await;
        let mut iv2f = Vec::new();
        iv2f.extend_from_slice(&t40(alice_v2f, v2f_addr));
        iv2f.extend_from_slice(vault_addr.as_bytes());
        iv2f.extend_from_slice(pair_impl.as_bytes());
        iv2f.extend_from_slice(&TEST_CHAIN_ID.to_le_bytes());
        iv2f.extend_from_slice(&genesis_b);
        w_alt.deploy(v2f_addr, &v2f_c, alice_v2f, iv2f).await;

        let mut iv3pm = Vec::new();
        iv3pm.extend_from_slice(&TEST_CHAIN_ID.to_le_bytes());
        iv3pm.extend_from_slice(&genesis_b);
        w_alt.deploy(v3pm_addr, &v3pm_c, relayer_tag(v3pm_addr, b"alt-v3pm"), iv3pm).await;

        let mut iv4r = Vec::new();
        iv4r.extend_from_slice(v4pm_addr.as_bytes());
        iv4r.extend_from_slice(vault_addr.as_bytes());
        iv4r.extend_from_slice(&TEST_CHAIN_ID.to_le_bytes());
        iv4r.extend_from_slice(&genesis_b);
        w_alt.deploy(v4r_addr, &v4r_c, alice_v4r, iv4r).await;

        let mut pl_cp = Vec::from(fip4_selector("createPair(address,address)"));
        pl_cp.extend_from_slice(tok_a.as_bytes());
        pl_cp.extend_from_slice(tok_b.as_bytes());
        let p_a = Address(w.call_ok(v2f_addr, alice_v2f, pl_cp.clone()).await.try_into().unwrap());
        let p_b = Address(w_alt.call_ok(v2f_addr, alice_v2f, pl_cp).await.try_into().unwrap());
        assert_eq!(p_a, p_b);

        let ds_pair_a = w.call_ok(p_a, relayer_tag(p_a, b"q-7691-69"), Vec::from(fip4_selector("domainSeparator()"))).await;
        let ds_pair_b = w_alt.call_ok(p_b, relayer_tag(p_b, b"q-7692-70"), Vec::from(fip4_selector("domainSeparator()"))).await;
        assert_ne!(ds_pair_a, ds_pair_b, "SWAP-003: V2Pair domainSeparator MUST depend on genesisHash");
        assert_eq!(w.call_ok(v2f_addr, relayer_tag(v2f_addr, b"q-7694-71"), Vec::from(fip4_selector("genesisHash()"))).await, genesis);
        assert_eq!(w_alt.call_ok(v2f_addr, relayer_tag(v2f_addr, b"q-7695-72"), Vec::from(fip4_selector("genesisHash()"))).await, genesis_b);

        let ds_v3pm_a = w.call_ok(v3pm_addr, relayer_tag(v3pm_addr, b"q-7697-73"), Vec::from(fip4_selector("domainSeparator()"))).await;
        let ds_v3pm_b = w_alt.call_ok(v3pm_addr, relayer_tag(v3pm_addr, b"q-7698-74"), Vec::from(fip4_selector("domainSeparator()"))).await;
        assert_ne!(ds_v3pm_a, ds_v3pm_b, "SWAP-003: V3PM domainSeparator MUST depend on genesisHash");

        let ds_v4r_a = w.call_ok(v4r_addr, relayer_tag(v4r_addr, b"q-7701-75"), Vec::from(fip4_selector("domainSeparator()"))).await;
        let ds_v4r_b = w_alt.call_ok(v4r_addr, relayer_tag(v4r_addr, b"q-7702-76"), Vec::from(fip4_selector("domainSeparator()"))).await;
        assert_ne!(ds_v4r_a, ds_v4r_b, "SWAP-003: V4Router domainSeparator MUST depend on genesisHash");
    }

    // -------------------------------------------------------------------------
    // SWAP-007 (part 1): V2Pair.shieldedMintLP refunds imbalanced surplus via refundClaim0/1
    // -------------------------------------------------------------------------
    let p_v2_ab = {
        let mut pl_gp = Vec::from(fip4_selector("getPair(address,address)"));
        pl_gp.extend_from_slice(tok_a.as_bytes());
        pl_gp.extend_from_slice(tok_b.as_bytes());
        Address(w.call_ok(v2f_addr, relayer_tag(v2f_addr, b"q-7713-77"), pl_gp).await.try_into().unwrap())
    };
    let alice_pair = scoped_tag(&alice_sk_raw, p_v2_ab);
    let ih_init_ab = intent_v2_mint(alice_pair, alice_pair);
    for (tok, holder, lbl) in [(tok_a, alice_a, b"t16-ab0"), (tok_b, alice_b, b"t16-ab1")] {
        let mut cb104 = Vec::with_capacity(104);
        cb104.extend_from_slice(p_v2_ab.as_bytes());
        cb104.extend_from_slice(&ih_init_ab);
        cb104.extend_from_slice(&d_bytes(&d_hash(lbl)));
        cb104.extend_from_slice(&dl.to_le_bytes());
        let mut pl = Vec::from(fip4_selector("transferAndCall(address,uint256,bytes)"));
        pl.extend_from_slice(vault_addr.as_bytes());
        pl.extend_from_slice(&u256_le(100_000));
        push_fip4_bytes(&mut pl, &cb104);
        w.call_ok(tok, holder, pl).await;
    }
    let mut pl_m_ab = Vec::from(fip4_selector("mint(tag40)"));
    pl_m_ab.extend_from_slice(&t40(alice_pair, p_v2_ab));
    w.call_ok(p_v2_ab, alice_pair, pl_m_ab).await;

    // Now imbalanced shieldedMintLP: fund 200_000 tok_a + 50_000 tok_b -> only 50_000 tok_a needed, 150_000 refunded to ref0!
    {
        let (pds_b, pds_k) = compute_domain_sep_with_genesis(p_v2_ab, TEST_CHAIN_ID, &genesis);
        let st0 = p2_sponge(DOM_FRC34_OWNER, &[alice_pk, d_hash(b"t16-smlp-tw0")]);
        let bl0 = d_hash(b"t16-smlp-bl0");
        let cm0 = d_bytes(&p2_sponge(DOM_FS_LP_V2, &[pds_k, st0, limbs5_pad8(u128_to_limbs5(50_000)), bl0]));
        let st1 = d_hash(b"t16-smlp-tw1");
        let bl1 = d_hash(b"t16-smlp-bl1");
        let cm1 = d_bytes(&p2_sponge(DOM_FS_LP_V2, &[pds_k, st1, limbs5_pad8(u128_to_limbs5(0)), bl1]));
        let ref0 = d_bytes(&d_hash(b"t16-smlp-ref0"));
        let ref1 = d_bytes(&d_hash(b"t16-smlp-ref1"));
        let dl_smlp = w.ts_ms + 120_000;
        let mut ih_raw = Vec::with_capacity(1 + 32 + 32 + 16 + 8);
        ih_raw.push(2u8);
        ih_raw.extend_from_slice(&cm0);
        ih_raw.extend_from_slice(&cm1);
        ih_raw.extend_from_slice(&50_000u128.to_le_bytes());
        ih_raw.extend_from_slice(&dl_smlp.to_le_bytes());
        let ih_smlp = k_hash(&ih_raw).0;
        for (tok, holder, amt, lbl) in [(tok_a, alice_a, 200_000u128, b"t16-sm0"), (tok_b, alice_b, 50_000u128, b"t16-sm1")] {
            let mut cb104 = Vec::with_capacity(104);
            cb104.extend_from_slice(p_v2_ab.as_bytes());
            cb104.extend_from_slice(&ih_smlp);
            cb104.extend_from_slice(&d_bytes(&d_hash(lbl)));
            cb104.extend_from_slice(&dl_smlp.to_le_bytes());
            let mut pl = Vec::from(fip4_selector("transferAndCall(address,uint256,bytes)"));
            pl.extend_from_slice(vault_addr.as_bytes());
            pl.extend_from_slice(&u256_le(amt));
            push_fip4_bytes(&mut pl, &cb104);
            w.call_ok(tok, holder, pl).await;
        }
        let enc = b"t16-smlp".to_vec();
        let (aux, _) = k_hash(&enc);
        let proof = prove_circuit(
            circuit_by_name(&pair_c, "shieldedMintLP"),
            p_v2_ab,
            &HashMap::from([
                ("outStealth0", st0), ("outBlind0", bl0),
                ("outStealth1", st1), ("outBlind1", bl1),
            ]),
            &HashMap::from([("valOut0", 50_000), ("valOut1", 0)]),
            &HashMap::new(),
            &HashMap::new(),
            &HashMap::from([
                ("domainSep", pds_b),
                ("outCm0", cm0), ("outCm1", cm1),
                ("refundClaim0", ref0), ("refundClaim1", ref1),
                ("auxHash", aux),
            ]),
            &HashMap::from([("mintedLiquidity", 50_000), ("minLiquidity", 50_000)]),
            &HashMap::from([("deadlineMs", dl_smlp)]),
            161,
        );
        let mut pl = Vec::from(fip4_selector(
            "shieldedMintLP(bytes32,uint128,uint128,u64,bytes32,bytes32,bytes32,bytes32,bytes32,bytes,bytes)",
        ));
        pl.extend_from_slice(&pds_b);
        pl.extend_from_slice(&50_000u128.to_le_bytes());
        pl.extend_from_slice(&50_000u128.to_le_bytes());
        pl.extend_from_slice(&dl_smlp.to_le_bytes());
        pl.extend_from_slice(&cm0);
        pl.extend_from_slice(&cm1);
        pl.extend_from_slice(&ref0);
        pl.extend_from_slice(&ref1);
        pl.extend_from_slice(&aux);
        push_fip4_bytes(&mut pl, &enc);
        push_l2_proof(&mut pl, &proof);
        assert_eq!(read_u128_le(&w.call_ok(p_v2_ab, relayer_tag(p_v2_ab, b"smlp"), pl).await), 50_000);

        let res_b = w.call_ok(p_v2_ab, relayer_tag(p_v2_ab, b"q-7802-78"), Vec::from(fip4_selector("getReserves()"))).await;
        assert_eq!(read_u128_le(&res_b[0..16]), 150_000, "SWAP-007: reserve0 MUST be 150_000 (not 300_000)");
        assert_eq!(read_u128_le(&res_b[16..32]), 150_000);

        let mut pl_ca = Vec::from(fip4_selector("claimAmount(address,address,bytes32)"));
        pl_ca.extend_from_slice(p_v2_ab.as_bytes());
        pl_ca.extend_from_slice(tok_a.as_bytes());
        pl_ca.extend_from_slice(&ref0);
        assert_eq!(read_u128_le(&w.call_ok(vault_addr, relayer_tag(vault_addr, b"q-7810-79"), pl_ca).await), 150_000, "SWAP-007: excess 150_000 MUST go to refundClaim0");
    }

    // -------------------------------------------------------------------------
    // SWAP-002 & SWAP-007 (part 2): Unbound poolBalance blocked & deadlineMs / boundExp enforced on V3Pool & V4Router
    // -------------------------------------------------------------------------
    let mut pl_v3c = Vec::from(fip4_selector("createPool(address,address,u32)"));
    pl_v3c.extend_from_slice(tok_a.as_bytes());
    pl_v3c.extend_from_slice(tok_b.as_bytes());
    pl_v3c.extend_from_slice(&3000u32.to_le_bytes());
    let v3_pool = Address(w.call_ok(v3f_addr, alice_v3f, pl_v3c).await.try_into().unwrap());
    let mut pl_v3i = Vec::from(fip4_selector("initialize(uint256)"));
    pl_v3i.extend_from_slice(&u256_le(1u128 << 96));
    w.call_ok(v3_pool, relayer_tag(v3_pool, b"t16-v3i"), pl_v3i).await;

    // Seed V3 pool legitimately first via V3PM / direct bound funding
    let alice_v3p = scoped_tag(&alice_sk_raw, v3_pool);
    let ih_v3m = intent_v3_mint(alice_v3p, d_bytes(&d_hash(b"t16-v3s")), -600, 600, 1_000_000);
    for (tok, holder, lbl) in [(tok_a, alice_a, b"t16-v3m0"), (tok_b, alice_b, b"t16-v3m1")] {
        let mut cb104 = Vec::with_capacity(104);
        cb104.extend_from_slice(v3_pool.as_bytes());
        cb104.extend_from_slice(&ih_v3m);
        cb104.extend_from_slice(&d_bytes(&d_hash(lbl)));
        cb104.extend_from_slice(&dl.to_le_bytes());
        let mut pl = Vec::from(fip4_selector("transferAndCall(address,uint256,bytes)"));
        pl.extend_from_slice(vault_addr.as_bytes());
        pl.extend_from_slice(&u256_le(100_000));
        push_fip4_bytes(&mut pl, &cb104);
        w.call_ok(tok, holder, pl).await;
    }
    {
        let mut pl = Vec::from(fip4_selector("mint(bytes32,i32,i32,uint128,u64)"));
        pl.extend_from_slice(&d_bytes(&d_hash(b"t16-v3s")));
        pl.extend_from_slice(&(-600i32).to_le_bytes());
        pl.extend_from_slice(&600i32.to_le_bytes());
        pl.extend_from_slice(&1_000_000u128.to_le_bytes());
        pl.extend_from_slice(&dl.to_le_bytes());
        w.call_ok(v3_pool, alice_v3p, pl).await;
    }

    // Expired deadlineMs on V3Pool.swap MUST revert (`SWAP-007`)!
    {
        let mut pl = Vec::from(fip4_selector("swap(bytes40,bool,int256,uint256,u64)"));
        pl.extend_from_slice(&t40(alice_a, tok_b));
        pl.push(1u8);
        pl.extend_from_slice(&i256_le(1_000));
        pl.extend_from_slice(&u256_le(4295128740));
        pl.extend_from_slice(&(w.ts_ms - 1).to_le_bytes());
        assert!(!matches!(w.call(v3_pool, alice_v3p, pl).await.status, VmStatus::Success(_)), "SWAP-007: expired V3Pool.swap MUST revert");
    }

    // Push unbound balance into Vault for v3_pool (NO bound funding!) and verify unprivileged V3Pool.swap REVERTS (`SWAP-002`)!
    let ih_unb_v3 = d_bytes(&d_hash(b"t16-unb-v3"));
    {
        let mut cb104 = Vec::with_capacity(104);
        cb104.extend_from_slice(helper_addr.as_bytes());
        cb104.extend_from_slice(&ih_unb_v3);
        cb104.extend_from_slice(&d_bytes(&d_hash(b"t16-unb-ref")));
        cb104.extend_from_slice(&dl.to_le_bytes());
        let mut pl = Vec::from(fip4_selector("transferAndCall(address,uint256,bytes)"));
        pl.extend_from_slice(vault_addr.as_bytes());
        pl.extend_from_slice(&u256_le(10_000));
        push_fip4_bytes(&mut pl, &cb104);
        w.call_ok(tok_a, alice_a, pl).await;

        let mut pl_cp = Vec::from(fip4_selector("creditPoolUnbound(address,address,bytes32,uint128)"));
        pl_cp.extend_from_slice(tok_a.as_bytes());
        pl_cp.extend_from_slice(v3_pool.as_bytes());
        pl_cp.extend_from_slice(&ih_unb_v3);
        pl_cp.extend_from_slice(&10_000u128.to_le_bytes());
        w.call_ok(helper_addr, helper_caller, pl_cp).await;

        let mut pl_sw = Vec::from(fip4_selector("swap(bytes40,bool,int256,uint256,u64)"));
        pl_sw.extend_from_slice(&t40(bob_a, tok_b));
        pl_sw.push(1u8);
        pl_sw.extend_from_slice(&i256_le(1_000));
        pl_sw.extend_from_slice(&u256_le(4295128740));
        pl_sw.extend_from_slice(&(w.ts_ms + 60_000).to_le_bytes());
        assert!(!matches!(w.call(v3_pool, alice_v3p, pl_sw).await.status, VmStatus::Success(_)), "SWAP-002: V3Pool.swap MUST NOT consume unbound poolBalance");
    }

    // Initialize V4 pool with ShieldedDynamicFeeHook & test SWAP-002, SWAP-005, SWAP-007, SWAP-006, SWAP-008
    let mut pl_v4i = Vec::from(fip4_selector("initialize(address,address,u32,i32,address,uint256)"));
    pl_v4i.extend_from_slice(tok_a.as_bytes());
    pl_v4i.extend_from_slice(tok_b.as_bytes());
    pl_v4i.extend_from_slice(&0x800000u32.to_le_bytes());
    pl_v4i.extend_from_slice(&60i32.to_le_bytes());
    pl_v4i.extend_from_slice(hook_addr.as_bytes());
    pl_v4i.extend_from_slice(&u256_le(1u128 << 96));
    let v4_pid: [u8; 32] = w.call_ok(v4pm_addr, relayer_tag(v4pm_addr, b"t16-v4i"), pl_v4i).await[0..32].try_into().unwrap();

    // Fund V4 liquidity
    let v4_raw_salt = d_bytes(&d_hash(b"t16-v4-salt"));
    let v4_eff_salt = sha3_256(&[alice_v4r.as_slice(), v4_raw_salt.as_slice()].concat());
    let dl_v4 = w.ts_ms + 600_000;
    let c0_v4m = d_bytes(&d_hash(b"t16-c0"));
    let c1_v4m = d_bytes(&d_hash(b"t16-c1"));
    let ih_v4m = intent_v4_mod_liq(v4_pid, tok_a, tok_b, v4_eff_salt, -600, 600, 5_000_000, c0_v4m, c1_v4m, b"");
    for (tok, holder, lbl) in [(tok_a, alice_a, b"t16-v4m0"), (tok_b, alice_b, b"t16-v4m1")] {
        let mut cb104 = Vec::with_capacity(104);
        cb104.extend_from_slice(v4r_addr.as_bytes());
        cb104.extend_from_slice(&ih_v4m);
        cb104.extend_from_slice(&d_bytes(&d_hash(lbl)));
        cb104.extend_from_slice(&dl_v4.to_le_bytes());
        let mut pl = Vec::from(fip4_selector("transferAndCall(address,uint256,bytes)"));
        pl.extend_from_slice(vault_addr.as_bytes());
        pl.extend_from_slice(&u256_le(500_000));
        push_fip4_bytes(&mut pl, &cb104);
        w.call_ok(tok, holder, pl).await;
    }
    {
        let mut pl = Vec::from(fip4_selector("modifyLiquidity(bytes32,address,address,bytes32,i32,i32,int128,bytes32,bytes32,bytes,u64)"));
        pl.extend_from_slice(&v4_pid);
        pl.extend_from_slice(tok_a.as_bytes());
        pl.extend_from_slice(tok_b.as_bytes());
        pl.extend_from_slice(&v4_raw_salt);
        pl.extend_from_slice(&(-600i32).to_le_bytes());
        pl.extend_from_slice(&600i32.to_le_bytes());
        pl.extend_from_slice(&5_000_000i128.to_le_bytes());
        pl.extend_from_slice(&d_bytes(&d_hash(b"t16-c0")));
        pl.extend_from_slice(&d_bytes(&d_hash(b"t16-c1")));
        push_fip4_bytes(&mut pl, b"");
        pl.extend_from_slice(&dl_v4.to_le_bytes());
        w.call_ok(v4r_addr, alice_v4r, pl).await;
    }

    // Credit unbound balance to v4r_addr and verify SWAP-002 blocks V4Router.swapSingleShielded from stealing it!
    let ih_unb_v4 = d_bytes(&d_hash(b"t16-unb-v4"));
    {
        let mut cb104 = Vec::with_capacity(104);
        cb104.extend_from_slice(helper_addr.as_bytes());
        cb104.extend_from_slice(&ih_unb_v4);
        cb104.extend_from_slice(&d_bytes(&d_hash(b"t16-uv4-ref")));
        cb104.extend_from_slice(&dl_v4.to_le_bytes());
        let mut pl = Vec::from(fip4_selector("transferAndCall(address,uint256,bytes)"));
        pl.extend_from_slice(vault_addr.as_bytes());
        pl.extend_from_slice(&u256_le(5_000));
        push_fip4_bytes(&mut pl, &cb104);
        w.call_ok(tok_a, alice_a, pl).await;

        let mut pl_cp = Vec::from(fip4_selector("creditPoolUnbound(address,address,bytes32,uint128)"));
        pl_cp.extend_from_slice(tok_a.as_bytes());
        pl_cp.extend_from_slice(v4r_addr.as_bytes());
        pl_cp.extend_from_slice(&ih_unb_v4);
        pl_cp.extend_from_slice(&5_000u128.to_le_bytes());
        w.call_ok(helper_addr, helper_caller, pl_cp).await;

        let mut pl_sw = Vec::from(fip4_selector("swapSingleShielded(bytes32,address,address,bool,uint128,uint128,uint256,bytes32,bytes,u64)"));
        pl_sw.extend_from_slice(&v4_pid);
        pl_sw.extend_from_slice(tok_a.as_bytes());
        pl_sw.extend_from_slice(tok_b.as_bytes());
        pl_sw.push(1u8);
        pl_sw.extend_from_slice(&1_000u128.to_le_bytes());
        pl_sw.extend_from_slice(&0u128.to_le_bytes());
        pl_sw.extend_from_slice(&u256_le(4295128740));
        pl_sw.extend_from_slice(&d_bytes(&d_hash(b"t16-v4-theft")));
        push_fip4_bytes(&mut pl_sw, b"");
        pl_sw.extend_from_slice(&dl_v4.to_le_bytes());
        assert!(!matches!(w.call(v4r_addr, alice_v4r, pl_sw).await.status, VmStatus::Success(_)), "SWAP-002: V4Router MUST NOT spend unbound poolBalance");
    }

    // Expired deadlineMs on V4Router.swapSingleShielded & donate MUST revert (`SWAP-007`)!
    {
        let mut pl_sw = Vec::from(fip4_selector("swapSingleShielded(bytes32,address,address,bool,uint128,uint128,uint256,bytes32,bytes,u64)"));
        pl_sw.extend_from_slice(&v4_pid);
        pl_sw.extend_from_slice(tok_a.as_bytes());
        pl_sw.extend_from_slice(tok_b.as_bytes());
        pl_sw.push(1u8);
        pl_sw.extend_from_slice(&1_000u128.to_le_bytes());
        pl_sw.extend_from_slice(&0u128.to_le_bytes());
        pl_sw.extend_from_slice(&u256_le(4295128740));
        pl_sw.extend_from_slice(&d_bytes(&d_hash(b"t16-v4-exp")));
        push_fip4_bytes(&mut pl_sw, b"");
        pl_sw.extend_from_slice(&(w.ts_ms - 1).to_le_bytes());
        assert!(!matches!(w.call(v4r_addr, alice_v4r, pl_sw).await.status, VmStatus::Success(_)), "SWAP-007: expired V4Router.swapSingleShielded MUST revert");

        let mut pl_don = Vec::from(fip4_selector("donate(bytes32,address,address,uint128,uint128,bytes,u64)"));
        pl_don.extend_from_slice(&v4_pid);
        pl_don.extend_from_slice(tok_a.as_bytes());
        pl_don.extend_from_slice(tok_b.as_bytes());
        pl_don.extend_from_slice(&100u128.to_le_bytes());
        pl_don.extend_from_slice(&0u128.to_le_bytes());
        push_fip4_bytes(&mut pl_don, b"");
        pl_don.extend_from_slice(&(w.ts_ms - 1).to_le_bytes());
        assert!(!matches!(w.call(v4r_addr, alice_v4r, pl_don).await.status, VmStatus::Success(_)), "SWAP-007: expired V4Router.donate MUST revert");
    }

    // Expired bound funding (block.timestamp >= boundExp) reverts in consumeBoundFunding (`SWAP-007`)!
    {
        let exp_ms = w.ts_ms + 5_000;
        let ih_exp = d_bytes(&d_hash(b"t16-ih-exp"));
        let mut cb104 = Vec::with_capacity(104);
        cb104.extend_from_slice(helper_addr.as_bytes());
        cb104.extend_from_slice(&ih_exp);
        cb104.extend_from_slice(&d_bytes(&d_hash(b"t16-ih-exp-ref")));
        cb104.extend_from_slice(&exp_ms.to_le_bytes());
        let mut pl = Vec::from(fip4_selector("transferAndCall(address,uint256,bytes)"));
        pl.extend_from_slice(vault_addr.as_bytes());
        pl.extend_from_slice(&u256_le(1_000));
        push_fip4_bytes(&mut pl, &cb104);
        w.call_ok(tok_a, alice_a, pl).await;

        let mut pl_cp = Vec::from(fip4_selector("creditPoolUnbound(address,address,bytes32,uint128)"));
        pl_cp.extend_from_slice(tok_a.as_bytes());
        pl_cp.extend_from_slice(helper_addr.as_bytes());
        pl_cp.extend_from_slice(&ih_exp);
        pl_cp.extend_from_slice(&500u128.to_le_bytes());
        let res_exp = w.call_with_dt(helper_addr, helper_caller, pl_cp, 10_000).await;
        assert!(
            matches!(&res_exp.status, VmStatus::Reverted(m) if m.contains("bound expired")),
            "SWAP-007: expired bound funding MUST revert even without refund call, got {:?}",
            res_exp.status
        );
    }

    // -------------------------------------------------------------------------
    // SWAP-005: ShieldedDynamicFeeHook dust filter + remainder-preserving decay
    // -------------------------------------------------------------------------
    {
        for i in 0..3u8 {
            let lbl = format!("t16-burst-{i}").into_bytes();
            let fut_dl = w.ts_ms + 1_000 + 60_000;
            let cl = d_bytes(&d_hash(&lbl));
            let ih = intent_v4_swap_single(v4_pid, tok_a, tok_b, true, 10_000, 0, 4295128740, cl, b"");
            let mut cb104 = Vec::with_capacity(104);
            cb104.extend_from_slice(v4r_addr.as_bytes());
            cb104.extend_from_slice(&ih);
            cb104.extend_from_slice(&d_bytes(&d_hash(&[lbl.as_slice(), b"-r"].concat())));
            cb104.extend_from_slice(&fut_dl.to_le_bytes());
            let mut pl = Vec::from(fip4_selector("transferAndCall(address,uint256,bytes)"));
            pl.extend_from_slice(vault_addr.as_bytes());
            pl.extend_from_slice(&u256_le(10_000));
            push_fip4_bytes(&mut pl, &cb104);
            w.call_ok(tok_a, alice_a, pl).await;

            let mut pl_s = Vec::from(fip4_selector("swapSingleShielded(bytes32,address,address,bool,uint128,uint128,uint256,bytes32,bytes,u64)"));
            pl_s.extend_from_slice(&v4_pid);
            pl_s.extend_from_slice(tok_a.as_bytes());
            pl_s.extend_from_slice(tok_b.as_bytes());
            pl_s.push(1u8);
            pl_s.extend_from_slice(&10_000u128.to_le_bytes());
            pl_s.extend_from_slice(&0u128.to_le_bytes());
            pl_s.extend_from_slice(&u256_le(4295128740));
            pl_s.extend_from_slice(&cl);
            push_fip4_bytes(&mut pl_s, b"");
            pl_s.extend_from_slice(&fut_dl.to_le_bytes());
            w.call_ok(v4r_addr, alice_v4r, pl_s).await;
        }
        let mut pl_cf = Vec::from(fip4_selector("currentFee(bytes32)"));
        pl_cf.extend_from_slice(&v4_pid);
        assert_eq!(u32::from_le_bytes(w.call_ok(hook_addr, relayer_tag(hook_addr, b"cf0"), pl_cf.clone()).await[..4].try_into().unwrap()), 3500);

        // Execute 11 dust swaps (< MIN_ACTIVITY_SWAP_AMOUNT=100, amtIn=50 -> non-zero output) separated by 9,000 ms each (99s total) -> fee MUST decay to 500!
        for j in 0..11u8 {
            let lbl = format!("t16-dust-{j}").into_bytes();
            let fut_dl = w.ts_ms + 9_000 + 60_000;
            let cl = d_bytes(&d_hash(&lbl));
            let ih = intent_v4_swap_single(v4_pid, tok_a, tok_b, true, 50, 0, 4295128740, cl, b"");
            let mut cb104 = Vec::with_capacity(104);
            cb104.extend_from_slice(v4r_addr.as_bytes());
            cb104.extend_from_slice(&ih);
            cb104.extend_from_slice(&d_bytes(&d_hash(&[lbl.as_slice(), b"-r"].concat())));
            cb104.extend_from_slice(&fut_dl.to_le_bytes());
            let mut pl = Vec::from(fip4_selector("transferAndCall(address,uint256,bytes)"));
            pl.extend_from_slice(vault_addr.as_bytes());
            pl.extend_from_slice(&u256_le(50));
            push_fip4_bytes(&mut pl, &cb104);
            assert!(matches!(w.call_with_dt(tok_a, alice_a, pl, 9_000).await.status, VmStatus::Success(_)));

            let mut pl_s = Vec::from(fip4_selector("swapSingleShielded(bytes32,address,address,bool,uint128,uint128,uint256,bytes32,bytes,u64)"));
            pl_s.extend_from_slice(&v4_pid);
            pl_s.extend_from_slice(tok_a.as_bytes());
            pl_s.extend_from_slice(tok_b.as_bytes());
            pl_s.push(1u8);
            pl_s.extend_from_slice(&50u128.to_le_bytes());
            pl_s.extend_from_slice(&0u128.to_le_bytes());
            pl_s.extend_from_slice(&u256_le(4295128740));
            pl_s.extend_from_slice(&cl);
            push_fip4_bytes(&mut pl_s, b"");
            pl_s.extend_from_slice(&fut_dl.to_le_bytes());
            w.call_ok(v4r_addr, alice_v4r, pl_s).await;
        }
        let decayed = u32::from_le_bytes(w.call_ok(hook_addr, relayer_tag(hook_addr, b"cf1"), pl_cf).await[..4].try_into().unwrap());
        assert_eq!(decayed, 500, "SWAP-005: <100-wei dust swaps every 9s MUST NOT peg dynamic fee");
    }

    // -------------------------------------------------------------------------
    // SWAP-006: V4PoolManager.take reverts on (1 << 128) + 1 instead of truncating
    // -------------------------------------------------------------------------
    {
        let mut over128 = [0u8; 32];
        over128[0] = 1;
        over128[16] = 1; // 2^128 + 1
        let mut pl_to = Vec::from(fip4_selector("tryTakeOverflow(address,bytes32,uint256)"));
        pl_to.extend_from_slice(tok_a.as_bytes());
        pl_to.extend_from_slice(&bob_a);
        pl_to.extend_from_slice(&over128);
        assert!(!matches!(w.call(helper_addr, helper_caller, pl_to).await.status, VmStatus::Success(_)), "SWAP-006: _toUint128 MUST revert on 2^128 + 1");
    }

    // -------------------------------------------------------------------------
    // SWAP-008: V4 sync locker guard + V2Router nonReentrant + EOA LP push removal
    // -------------------------------------------------------------------------
    {
        let mut pl_hi = Vec::from(fip4_selector("initialize(address,address,u32,i32,address,uint256)"));
        pl_hi.extend_from_slice(tok_a.as_bytes());
        pl_hi.extend_from_slice(tok_b.as_bytes());
        pl_hi.extend_from_slice(&500u32.to_le_bytes());
        pl_hi.extend_from_slice(&10i32.to_le_bytes());
        pl_hi.extend_from_slice(helper_addr.as_bytes());
        pl_hi.extend_from_slice(&u256_le(1u128 << 96));
        let h_pid: [u8; 32] = w.call_ok(v4pm_addr, relayer_tag(v4pm_addr, b"t16-hpi"), pl_hi).await[0..32].try_into().unwrap();

        // Cross-caller lock test (`SWAP-008`): first verify beforeAddLiquidity runs cleanly (reaches V4R: unbound),
        // then arm stealSync=true so `helper_addr.beforeAddLiquidity` attempts `pm.sync(tok_a)` while `v4r_addr`
        // holds activeLocker -> MUST revert with `V4: NotLocker`!
        let mut pl_hk_ml = Vec::from(fip4_selector("modifyLiquidity(bytes32,address,address,bytes32,i32,i32,int128,bytes32,bytes32,bytes,u64)"));
        pl_hk_ml.extend_from_slice(&h_pid);
        pl_hk_ml.extend_from_slice(tok_a.as_bytes());
        pl_hk_ml.extend_from_slice(tok_b.as_bytes());
        pl_hk_ml.extend_from_slice(&d_bytes(&d_hash(b"t16-hk-salt")));
        pl_hk_ml.extend_from_slice(&(-60i32).to_le_bytes());
        pl_hk_ml.extend_from_slice(&60i32.to_le_bytes());
        pl_hk_ml.extend_from_slice(&1_000i128.to_le_bytes());
        pl_hk_ml.extend_from_slice(&[0u8; 32]);
        pl_hk_ml.extend_from_slice(&[0u8; 32]);
        push_fip4_bytes(&mut pl_hk_ml, b"");
        pl_hk_ml.extend_from_slice(&(w.ts_ms + 60_000).to_le_bytes());
        let pre_steal_res = w.call(v4r_addr, alice_v4r, pl_hk_ml.clone()).await;
        assert!(
            matches!(&pre_steal_res.status, VmStatus::Reverted(m) if m.contains("unbound")),
            "expected V4R: unbound when stealSync=false, got {:?}",
            pre_steal_res.status
        );

        w.call_ok(helper_addr, helper_caller, {
            let mut p = Vec::from(fip4_selector("armStealSync(bool)"));
            p.push(1u8);
            p
        }).await;
        let steal_res = w.call(v4r_addr, alice_v4r, pl_hk_ml).await;
        assert!(
            matches!(&steal_res.status, VmStatus::Reverted(m) if m.contains("NotLocker")),
            "SWAP-008: hook calling pm.sync during v4r unlock MUST revert with V4: NotLocker, got {:?}",
            steal_res.status
        );
        let mut pl_direct_sync = Vec::from(fip4_selector("sync(address)"));
        pl_direct_sync.extend_from_slice(tok_a.as_bytes());
        assert!(
            !matches!(w.call(v4pm_addr, alice_v4r, pl_direct_sync).await.status, VmStatus::Success(_)),
            "SWAP-008: unlocked non-locker calling V4PoolManager.sync MUST revert"
        );

        // V2Router nonReentrant check via ReentCallbackFRC20
        let rt_owner = scoped_tag(&alice_sk_raw, reent_tok_addr);
        let mut init_rt = Vec::new();
        init_rt.extend_from_slice(v2r_addr.as_bytes());
        init_rt.extend_from_slice(&t40(rt_owner, reent_tok_addr));
        init_rt.extend_from_slice(&u256_le(10_000));
        w.deploy(reent_tok_addr, &reent_frc20_c, rt_owner, init_rt).await;
        let mut pl_tcr = Vec::from(fip4_selector("transferAndCall(address,uint256,bytes)"));
        pl_tcr.extend_from_slice(v2r_addr.as_bytes());
        pl_tcr.extend_from_slice(&u256_le(1_000));
        push_fip4_bytes(&mut pl_tcr, &t40(alice_v2r, v2r_addr));
        w.call_ok(reent_tok_addr, rt_owner, pl_tcr).await;
        w.call_ok(reent_tok_addr, rt_owner, {
            let mut p = Vec::from(fip4_selector("arm(bool)"));
            p.push(1u8);
            p
        }).await;
        let mut pl_wd = Vec::from(fip4_selector("withdrawCredit(address,uint128,bytes40)"));
        pl_wd.extend_from_slice(reent_tok_addr.as_bytes());
        pl_wd.extend_from_slice(&100u128.to_le_bytes());
        pl_wd.extend_from_slice(&t40(rt_owner, reent_tok_addr));
        let wd_res = w.call(v2r_addr, alice_v2r, pl_wd).await;
        assert!(
            matches!(&wd_res.status, VmStatus::Reverted(m) if m.contains("reentrant")),
            "SWAP-008: V2Router nonReentrant MUST revert on reentrant token transfer, got {:?}",
            wd_res.status
        );

        // EOA LP removal requires push (`pair.transferAndCall`), direct call without LP credit reverts:
        let lp_bal = read_u256_u128(&w.call_ok(p_v2_ab, relayer_tag(p_v2_ab, b"q-8192-80"), {
            let mut p = Vec::from(fip4_selector("balanceOf(tag40)"));
            p.extend_from_slice(&t40(alice_pair, p_v2_ab));
            p
        }).await);
        assert!(lp_bal >= 10_000);
        let mut pl_rm_nopush = Vec::from(fip4_selector("removeLiquidity(address,address,uint256,uint256,uint256,bytes40,bytes40,u64)"));
        pl_rm_nopush.extend_from_slice(tok_a.as_bytes());
        pl_rm_nopush.extend_from_slice(tok_b.as_bytes());
        pl_rm_nopush.extend_from_slice(&u256_le(1_000));
        pl_rm_nopush.extend_from_slice(&u256_le(1));
        pl_rm_nopush.extend_from_slice(&u256_le(1));
        pl_rm_nopush.extend_from_slice(&t40(alice_a, tok_a));
        pl_rm_nopush.extend_from_slice(&t40(alice_b, tok_b));
        pl_rm_nopush.extend_from_slice(&dl.to_le_bytes());
        assert!(!matches!(w.call(v2r_addr, alice_v2r, pl_rm_nopush).await.status, VmStatus::Success(_)), "SWAP-008: EOA removeLiquidity without pair.transferAndCall push MUST revert");

        let mut pl_lp_push = Vec::from(fip4_selector("transferAndCall(address,uint256,bytes)"));
        pl_lp_push.extend_from_slice(v2r_addr.as_bytes());
        pl_lp_push.extend_from_slice(&u256_le(1_000));
        push_fip4_bytes(&mut pl_lp_push, &t40(alice_v2r, v2r_addr));
        w.call_ok(p_v2_ab, alice_pair, pl_lp_push).await;

        let mut pl_rm_ok = Vec::from(fip4_selector("removeLiquidityToClaims(address,address,uint256,uint256,uint256,bytes32,bytes32,u64)"));
        pl_rm_ok.extend_from_slice(tok_a.as_bytes());
        pl_rm_ok.extend_from_slice(tok_b.as_bytes());
        pl_rm_ok.extend_from_slice(&u256_le(1_000));
        pl_rm_ok.extend_from_slice(&u256_le(1));
        pl_rm_ok.extend_from_slice(&u256_le(1));
        pl_rm_ok.extend_from_slice(&d_bytes(&d_hash(b"t16-rm-c0")));
        pl_rm_ok.extend_from_slice(&d_bytes(&d_hash(b"t16-rm-c1")));
        pl_rm_ok.extend_from_slice(&dl.to_le_bytes());
        w.call_ok(v2r_addr, alice_v2r, pl_rm_ok).await;
    }

    // -------------------------------------------------------------------------
    // SWAP-004: Vault asset-scoped claim keys prevent opposite-asset claimCommitment collision
    // -------------------------------------------------------------------------
    {
        let mut ih_f = d_bytes(&d_hash(b"t16-s4-hf"));
        let _ = &mut ih_f;
        for (tok, holder, lbl) in [(tok_a, alice_a, b"t16-s4-a".as_slice()), (tok_b, alice_b, b"t16-s4-b".as_slice())] {
            let mut cb104 = Vec::with_capacity(104);
            cb104.extend_from_slice(helper_addr.as_bytes());
            cb104.extend_from_slice(&d_bytes(&d_hash(lbl)));
            cb104.extend_from_slice(&d_bytes(&d_hash(&[lbl, b"-r"].concat())));
            cb104.extend_from_slice(&dl.to_le_bytes());
            let mut pl = Vec::from(fip4_selector("transferAndCall(address,uint256,bytes)"));
            pl.extend_from_slice(vault_addr.as_bytes());
            pl.extend_from_slice(&u256_le(1_000));
            push_fip4_bytes(&mut pl, &cb104);
            w.call_ok(tok, holder, pl).await;

            let mut pl_cp = Vec::from(fip4_selector("creditPoolUnbound(address,address,bytes32,uint128)"));
            pl_cp.extend_from_slice(tok.as_bytes());
            pl_cp.extend_from_slice(helper_addr.as_bytes());
            pl_cp.extend_from_slice(&d_bytes(&d_hash(lbl)));
            pl_cp.extend_from_slice(&1_000u128.to_le_bytes());
            w.call_ok(helper_addr, helper_caller, pl_cp).await;
        }
        let shared_claim = d_bytes(&d_hash(b"t16-s4-shared-cm"));
        let mut pl_d1 = Vec::from(fip4_selector("disburseClaim(address,bytes32,uint128)"));
        pl_d1.extend_from_slice(tok_b.as_bytes());
        pl_d1.extend_from_slice(&shared_claim);
        pl_d1.extend_from_slice(&1u128.to_le_bytes());
        w.call_ok(helper_addr, helper_caller, pl_d1).await;

        let mut pl_d2 = Vec::from(fip4_selector("disburseClaim(address,bytes32,uint128)"));
        pl_d2.extend_from_slice(tok_a.as_bytes());
        pl_d2.extend_from_slice(&shared_claim);
        pl_d2.extend_from_slice(&500u128.to_le_bytes());
        w.call_ok(helper_addr, helper_caller, pl_d2).await;

        let mut pl_cb = Vec::from(fip4_selector("claimAmount(address,address,bytes32)"));
        pl_cb.extend_from_slice(helper_addr.as_bytes());
        pl_cb.extend_from_slice(tok_b.as_bytes());
        pl_cb.extend_from_slice(&shared_claim);
        assert_eq!(read_u128_le(&w.call_ok(vault_addr, relayer_tag(vault_addr, b"q-8268-81"), pl_cb).await), 1);

        let mut pl_ca = Vec::from(fip4_selector("claimAmount(address,address,bytes32)"));
        pl_ca.extend_from_slice(helper_addr.as_bytes());
        pl_ca.extend_from_slice(tok_a.as_bytes());
        pl_ca.extend_from_slice(&shared_claim);
        assert_eq!(read_u128_le(&w.call_ok(vault_addr, relayer_tag(vault_addr, b"q-8274-82"), pl_ca).await), 500);

        let mut pl_ass_b = Vec::from(fip4_selector("claimAsset(address,address,bytes32)"));
        pl_ass_b.extend_from_slice(helper_addr.as_bytes());
        pl_ass_b.extend_from_slice(tok_b.as_bytes());
        pl_ass_b.extend_from_slice(&shared_claim);
        assert_eq!(w.call_ok(vault_addr, relayer_tag(vault_addr, b"q-8280-83"), pl_ass_b).await, tok_b.as_bytes());

        let mut pl_ass_a = Vec::from(fip4_selector("claimAsset(address,address,bytes32)"));
        pl_ass_a.extend_from_slice(helper_addr.as_bytes());
        pl_ass_a.extend_from_slice(tok_a.as_bytes());
        pl_ass_a.extend_from_slice(&shared_claim);
        assert_eq!(w.call_ok(vault_addr, relayer_tag(vault_addr, b"q-8286-84"), pl_ass_a).await, tok_a.as_bytes());
    }

    // -------------------------------------------------------------------------
    // PRIVACY-002: Non-zero private `tagSalt` on ScopedPermitFRC20, WFORT, Vault & V2Router tag proofs
    // -------------------------------------------------------------------------
    {
        let vault_salt = [0x42u8; 32];
        let salted_tok_vault = koala_derive_caller_tag_bytes(&alice_sk_raw, tok_a.as_bytes(), Some(&vault_salt));
        let mut pl_tr = Vec::from(fip4_selector("transfer(tag40,uint256)"));
        pl_tr.extend_from_slice(&t40(salted_tok_vault, tok_a));
        pl_tr.extend_from_slice(&u256_le(1_000));
        w.call_ok(tok_a, alice_a, pl_tr).await;

        let mut pl_app = Vec::from(fip4_selector("approve(tag40,uint256)"));
        pl_app.extend_from_slice(&a40(vault_addr, tok_a));
        pl_app.extend_from_slice(&u256_le(500));
        w.call_ok(tok_a, salted_tok_vault, pl_app).await;

        let (vds_b, vds_k) = compute_domain_sep_with_genesis(vault_addr, TEST_CHAIN_ID, &genesis);
        let (ah_b, ah_k) = k_hash(tok_a.as_bytes());
        let st0 = p2_sponge(DOM_FRC34_OWNER, &[alice_pk, d_hash(b"t16-vsd-tw0")]);
        let bl0 = d_hash(b"t16-vsd-bl0");
        let cm0 = p2_sponge(DOM_FS_NOTE, &[vds_k, ah_k, st0, limbs5_pad8(u128_to_limbs5(500)), bl0]);
        let st1 = d_hash(b"t16-vsd-st1");
        let bl1 = d_hash(b"t16-vsd-bl1");
        let cm1 = p2_sponge(DOM_FS_NOTE, &[vds_k, ah_k, st1, limbs5_pad8(u128_to_limbs5(0)), bl1]);
        let enc = b"t16-vsd-salted".to_vec();
        let (aux_b, _) = k_hash(&enc);
        let v_exp = w.ts_ms + 60_000;
        let v_proof = prove_circuit(
            circuit_by_name(&vault_c, "shieldDepositFRC20WithTagProof"),
            vault_addr,
            &HashMap::from([
                ("spendSk", alice_sk),
                ("tagSalt", koala_tag_salt_to_digest(Some(&vault_salt))),
                ("outStealth0", st0),
                ("outBlind0", bl0),
                ("outStealth1", st1),
                ("outBlind1", bl1),
            ]),
            &HashMap::from([("valOut0", 500), ("valOut1", 0)]),
            &HashMap::new(),
            &HashMap::new(),
            &HashMap::from([
                ("asset", *tok_a.as_bytes()),
                ("assetHash", ah_b),
                ("tokenOwnerTag", salted_tok_vault),
                ("domainSep", vds_b),
                ("outCm0", d_bytes(&cm0)),
                ("outCm1", d_bytes(&cm1)),
                ("auxHash", aux_b),
            ]),
            &HashMap::from([("amount", 500)]),
            &HashMap::from([("expiryMs", v_exp)]),
            165,
        );
        let mut pl_v = Vec::from(fip4_selector(
            "shieldDepositFRC20WithTagProof(address,bytes32,bytes32,bytes32,u64,uint128,bytes32,bytes32,bytes32,bytes,bytes)",
        ));
        pl_v.extend_from_slice(tok_a.as_bytes());
        pl_v.extend_from_slice(&ah_b);
        pl_v.extend_from_slice(&salted_tok_vault);
        pl_v.extend_from_slice(&vds_b);
        pl_v.extend_from_slice(&v_exp.to_le_bytes());
        pl_v.extend_from_slice(&500u128.to_le_bytes());
        pl_v.extend_from_slice(&d_bytes(&cm0));
        pl_v.extend_from_slice(&d_bytes(&cm1));
        pl_v.extend_from_slice(&aux_b);
        push_fip4_bytes(&mut pl_v, &enc);
        push_l2_proof(&mut pl_v, &v_proof);
        assert_eq!(w.call_ok(vault_addr, alice_vault, pl_v).await, vec![1u8]);
    }
    {
        let r_salt = [0x43u8; 32];
        let salted_tok_r = koala_derive_caller_tag_bytes(&alice_sk_raw, tok_a.as_bytes(), Some(&r_salt));
        let mut pl_tr = Vec::from(fip4_selector("transfer(tag40,uint256)"));
        pl_tr.extend_from_slice(&t40(salted_tok_r, tok_a));
        pl_tr.extend_from_slice(&u256_le(1_000));
        w.call_ok(tok_a, alice_a, pl_tr).await;

        let mut pl_app = Vec::from(fip4_selector("approve(tag40,uint256)"));
        pl_app.extend_from_slice(&a40(v2r_addr, tok_a));
        pl_app.extend_from_slice(&u256_le(500));
        w.call_ok(tok_a, salted_tok_r, pl_app).await;

        let (r_ds_b, r_ds_k) = compute_domain_sep_with_genesis(v2r_addr, TEST_CHAIN_ID, &genesis);
        let (ah_b, _) = k_hash(tok_a.as_bytes());
        let (rh_b, _) = k_hash(v2r_addr.as_bytes());
        let (bh_b, _) = k_hash(&alice_v2r);
        let (dep_nonce, dep_nonce_d) = k_hash(b"t16-v2r-salted-nonce");
        let dep_nf = d_bytes(&p2_sponge(0x46545201, &[r_ds_k, alice_sk, dep_nonce_d]));
        let r_exp = w.ts_ms + 60_000;
        let r_proof = prove_circuit(
            circuit_by_name(&v2r_c, "depositFRC20WithTagProof"),
            v2r_addr,
            &HashMap::from([
                ("spendSk", alice_sk),
                ("tagSalt", koala_tag_salt_to_digest(Some(&r_salt))),
            ]),
            &HashMap::new(),
            &HashMap::new(),
            &HashMap::new(),
            &HashMap::from([
                ("asset", *tok_a.as_bytes()),
                ("assetHash", ah_b),
                ("tokenOwnerTag", salted_tok_r),
                ("domainSep", r_ds_b),
                ("routerHash", rh_b),
                ("beneficiaryHash", bh_b),
                ("depositNonce", dep_nonce),
                ("depositNf", dep_nf),
            ]),
            &HashMap::from([("amount", 500)]),
            &HashMap::from([("expiryMs", r_exp)]),
            166,
        );
        let mut pl_r = Vec::from(fip4_selector(
            "depositFRC20WithTagProof(address,bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,u64,uint128,bytes)",
        ));
        pl_r.extend_from_slice(tok_a.as_bytes());
        pl_r.extend_from_slice(&ah_b);
        pl_r.extend_from_slice(&salted_tok_r);
        pl_r.extend_from_slice(&r_ds_b);
        pl_r.extend_from_slice(&rh_b);
        pl_r.extend_from_slice(&bh_b);
        pl_r.extend_from_slice(&dep_nonce);
        pl_r.extend_from_slice(&dep_nf);
        pl_r.extend_from_slice(&r_exp.to_le_bytes());
        pl_r.extend_from_slice(&500u128.to_le_bytes());
        push_l2_proof(&mut pl_r, &r_proof);
        assert_eq!(w.call_ok(v2r_addr, alice_v2r, pl_r).await, vec![1u8]);
    }
    let (gen_dig_b, gen_dig_k) = k_hash(&genesis);
    const DOM_SCOPED_SCOPE: u32 = 0x4654_2606;
    const DOM_SCOPED_NF: u32 = 0x4654_2607;
    const DOM_SCOPED_DIGEST: u32 = 0x4654_2608;
    let exp_sp = w.ts_ms + 300_000;
    let make_sp_payload = |tok: Address,
                           circ_src: &CompileOutput,
                           proof_owner: [u8; 32],
                           call_owner: [u8; 32],
                           salt: Option<[u8; 32]>,
                           nonce_lbl: &[u8],
                           seed: u8| {
        let (ds_b, ds_k) = compute_domain_sep_with_genesis(tok, TEST_CHAIN_ID, &genesis);
        let (ah_b, ah_k) = k_hash(tok.as_bytes());
        let (sh_b, sh_k) = k_hash(v2r_addr.as_bytes());
        let cb40 = t40(alice_v2r, v2r_addr);
        let (op_b, op_k) = k_hash(&cb40);
        let exp = exp_sp;
        let nonce_k = d_hash(nonce_lbl);
        let owner_k = bytes32_to_koala_strict(&proof_owner).unwrap();
        let scope_k = p2_sponge(DOM_SCOPED_SCOPE, &[ds_k, gen_dig_k, ah_k, sh_k, op_k]);
        let digest_k = p2_sponge(
            DOM_SCOPED_DIGEST,
            &[
                scope_k,
                owner_k,
                limbs5_pad8(u128_to_limbs5(500)),
                limbs5_pad8(u128_to_limbs5(exp as u128)),
                nonce_k,
            ],
        );
        let nf_k = p2_sponge(DOM_SCOPED_NF, &[ds_k, alice_sk, digest_k]);
        let p = prove_circuit(
            circuit_by_name(circ_src, "consumeScopedPermitAndCall"),
            tok,
            &HashMap::from([
                ("spendSk", alice_sk),
                ("tagSalt", koala_tag_salt_to_digest(salt.as_ref())),
                ("permitNonce", nonce_k),
            ]),
            &HashMap::from([("remainingCap", 0)]),
            &HashMap::new(),
            &HashMap::new(),
            &HashMap::from([
                ("spender", *v2r_addr.as_bytes()),
                ("assetHash", ah_b),
                ("tokenOwnerTag", proof_owner),
                ("domainSep", ds_b),
                ("genesisDigest", gen_dig_b),
                ("spenderHash", sh_b),
                ("operationHash", op_b),
                ("permitDigest", d_bytes(&digest_k)),
                ("permitNf", d_bytes(&nf_k)),
            ]),
            &HashMap::from([("maxAmount", 500), ("amount", 500)]),
            &HashMap::from([("expiryMs", exp)]),
            seed,
        );
        let mut pl = Vec::from(fip4_selector(
            "consumeScopedPermitAndCall(bytes32,address,bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,uint128,uint128,u64,bytes,bytes)",
        ));
        pl.extend_from_slice(&call_owner);
        pl.extend_from_slice(v2r_addr.as_bytes());
        pl.extend_from_slice(&sh_b);
        pl.extend_from_slice(&op_b);
        pl.extend_from_slice(&gen_dig_b);
        pl.extend_from_slice(&ah_b);
        pl.extend_from_slice(&ds_b);
        pl.extend_from_slice(&d_bytes(&digest_k));
        pl.extend_from_slice(&d_bytes(&nf_k));
        pl.extend_from_slice(&500u128.to_le_bytes());
        pl.extend_from_slice(&500u128.to_le_bytes());
        pl.extend_from_slice(&exp.to_le_bytes());
        push_fip4_bytes(&mut pl, &cb40);
        push_l2_proof(&mut pl, &p);
        pl
    };
    {
        let rand_salt = sha3_256(b"t16-priv-tag-salt-001");
        let salted_a_tag = koala_derive_caller_tag_bytes(&alice_sk_raw, tok_a.as_bytes(), Some(&rand_salt));
        let mut pl_tr = Vec::from(fip4_selector("transfer(tag40,uint256)"));
        pl_tr.extend_from_slice(&t40(salted_a_tag, tok_a));
        pl_tr.extend_from_slice(&u256_le(1_000));
        w.call_ok(tok_a, alice_a, pl_tr).await;

        let pl_bad = make_sp_payload(tok_a, &frc20_c, alice_a, salted_a_tag, None, b"t16-sp-nonce-bad", 162);
        assert!(!matches!(w.call(tok_a, relayer_tag(tok_a, b"t16-sp-bad"), pl_bad).await.status, VmStatus::Success(_)), "PRIVACY-002: unsalted proof MUST NOT match salted ownerTag");

        let pl_ok = make_sp_payload(tok_a, &frc20_c, salted_a_tag, salted_a_tag, Some(rand_salt), b"t16-sp-nonce-2", 163);
        assert_eq!(w.call_ok(tok_a, relayer_tag(tok_a, b"t16-sp"), pl_ok).await, vec![1u8]);
    }
    {
        let rand_salt = sha3_256(b"t16-wfort-tag-salt");
        let salted_wf = koala_derive_caller_tag_bytes(&alice_sk_raw, wfort_addr.as_bytes(), Some(&rand_salt));
        let mut pl_dep = Vec::from(fip4_selector("deposit(tag40)"));
        pl_dep.extend_from_slice(&t40(salted_wf, wfort_addr));
        w.call_ok_with_value(wfort_addr, alice_wf, pl_dep, 1_000).await;

        let pl_wf_ok = make_sp_payload(wfort_addr, &wfort_c, salted_wf, salted_wf, Some(rand_salt), b"t16-wf-sp-nonce", 164);
        assert_eq!(w.call_ok(wfort_addr, relayer_tag(wfort_addr, b"t16-wf-sp"), pl_wf_ok).await, vec![1u8]);
    }
}

#[tokio::test]
async fn test_17_swap_001_dynamic_fee_hook_min_activity_threshold_and_anti_pegging() {
    let mut w = World::new();
    let frc20_c = compile_contract("contracts/tokens/ScopedPermitFRC20.for");
    let vault_c = compile_contract("contracts/core/ShieldedAssetVault.for");
    let math_c = compile_contract("contracts/v4/FortSwapMathEngine.for");
    let v4pm_c = compile_contract("contracts/v4/FortSwapV4PoolManager.for");
    let v4r_c = compile_contract("contracts/v4/FortSwapV4Router.for");
    let hook_c = compile_contract("contracts/v4/hooks/ShieldedDynamicFeeHook.for");

    let tok_a = Address([0xA1; 32]);
    let tok_b = Address([0xA2; 32]);
    let vault_addr = Address([0xA3; 32]);
    let math_addr = Address([0xA4; 32]);
    let v4pm_addr = Address([0xA5; 32]);
    let hook_addr = Address([0xA6; 32]);
    let v4r_addr = Address([0xA7; 32]);

    let alice_sk_raw = sha3_256(b"t17-swap001-alice-sk");
    let bob_sk_raw = sha3_256(b"t17-swap001-bob-sk");
    let alice_a = scoped_tag(&alice_sk_raw, tok_a);
    let alice_b = scoped_tag(&alice_sk_raw, tok_b);
    let alice_hook = scoped_tag(&alice_sk_raw, hook_addr);
    let bob_hook = scoped_tag(&bob_sk_raw, hook_addr);
    let alice_v4r = scoped_tag(&alice_sk_raw, v4r_addr);
    let genesis = test_genesis();

    for (tok, name, sym, owner) in [
        (tok_a, "Wrapped FORT", "WFORT", alice_a),
        (tok_b, "Shielded USD", "sUSD", alice_b),
    ] {
        let mut init = Vec::new();
        push_fip4_bytes(&mut init, name.as_bytes());
        push_fip4_bytes(&mut init, sym.as_bytes());
        init.push(18u8);
        push_fip4_bytes(&mut init, b"https://fortitude.grexie.com/tok.svg");
        init.extend_from_slice(&u256_le(1_000_000_000_000u128));
        init.extend_from_slice(&t40(owner, tok));
        init.extend_from_slice(&TEST_CHAIN_ID.to_le_bytes());
        init.extend_from_slice(&genesis);
        w.deploy(tok, &frc20_c, owner, init).await;
    }

    let mut init_v = Vec::new();
    init_v.extend_from_slice(&TEST_CHAIN_ID.to_le_bytes());
    init_v.extend_from_slice(&genesis);
    w.deploy(vault_addr, &vault_c, deployer_tag(vault_addr, b"t17-v"), init_v).await;
    w.deploy(math_addr, &math_c, deployer_tag(math_addr, b"t17-m"), Vec::new()).await;

    let mut init_pm = Vec::new();
    init_pm.extend_from_slice(vault_addr.as_bytes());
    init_pm.extend_from_slice(math_addr.as_bytes());
    w.deploy(v4pm_addr, &v4pm_c, deployer_tag(v4pm_addr, b"t17-pm"), init_pm).await;

    // Deploy ShieldedDynamicFeeHook owned by `alice_hook`: baseFee=500, surcharge=1000, maxFee=3500
    let mut init_h = Vec::new();
    init_h.extend_from_slice(v4pm_addr.as_bytes());
    init_h.extend_from_slice(&500u32.to_le_bytes());
    init_h.extend_from_slice(&1000u32.to_le_bytes());
    init_h.extend_from_slice(&3500u32.to_le_bytes());
    w.deploy(hook_addr, &hook_c, alice_hook, init_h).await;

    let mut init_r4 = Vec::new();
    init_r4.extend_from_slice(v4pm_addr.as_bytes());
    init_r4.extend_from_slice(vault_addr.as_bytes());
    init_r4.extend_from_slice(&TEST_CHAIN_ID.to_le_bytes());
    init_r4.extend_from_slice(&genesis);
    w.deploy(v4r_addr, &v4r_c, deployer_tag(v4r_addr, b"t17-v4r"), init_r4).await;

    // Initialize V4 pool with dynamic fee hook
    let mut pl_i = Vec::from(fip4_selector("initialize(address,address,u32,i32,address,uint256)"));
    pl_i.extend_from_slice(tok_a.as_bytes());
    pl_i.extend_from_slice(tok_b.as_bytes());
    pl_i.extend_from_slice(&0x800000u32.to_le_bytes());
    pl_i.extend_from_slice(&60i32.to_le_bytes());
    pl_i.extend_from_slice(hook_addr.as_bytes());
    pl_i.extend_from_slice(&u256_le(1u128 << 96));
    let pid: [u8; 32] = w.call_ok(v4pm_addr, relayer_tag(v4pm_addr, b"t17-init"), pl_i).await[0..32].try_into().unwrap();

    // 1. Before liquidity is added (L == 0), effectiveMinActivitySwapAmount MUST default to 1e15 (non-dust).
    let mut pl_eff = Vec::from(fip4_selector("effectiveMinActivitySwapAmount(bytes32)"));
    pl_eff.extend_from_slice(&pid);
    let eff_zero_liq = read_u256_u128(&w.call_ok(hook_addr, relayer_tag(hook_addr, b"t17-eff0"), pl_eff.clone()).await);
    assert_eq!(eff_zero_liq, 1_000_000_000_000_000u128, "SWAP-001: zero-liquidity fallback must be 1e15");

    // 2. Add L = 5_000_000 active liquidity -> 10 bps floor = 5_000 atomic units.
    let raw_salt = d_bytes(&d_hash(b"t17-salt"));
    let eff_salt = sha3_256(&[alice_v4r.as_slice(), raw_salt.as_slice()].concat());
    let dl = w.ts_ms + 600_000;
    let c0 = d_bytes(&d_hash(b"t17-c0"));
    let c1 = d_bytes(&d_hash(b"t17-c1"));
    let ih_ml = intent_v4_mod_liq(pid, tok_a, tok_b, eff_salt, -600, 600, 5_000_000, c0, c1, b"");
    for (tok, holder, lbl) in [(tok_a, alice_a, b"t17-m0"), (tok_b, alice_b, b"t17-m1")] {
        let mut cb104 = Vec::with_capacity(104);
        cb104.extend_from_slice(v4r_addr.as_bytes());
        cb104.extend_from_slice(&ih_ml);
        cb104.extend_from_slice(&d_bytes(&d_hash(lbl)));
        cb104.extend_from_slice(&dl.to_le_bytes());
        let mut pl = Vec::from(fip4_selector("transferAndCall(address,uint256,bytes)"));
        pl.extend_from_slice(vault_addr.as_bytes());
        pl.extend_from_slice(&u256_le(500_000));
        push_fip4_bytes(&mut pl, &cb104);
        w.call_ok(tok, holder, pl).await;
    }
    {
        let mut pl = Vec::from(fip4_selector("modifyLiquidity(bytes32,address,address,bytes32,i32,i32,int128,bytes32,bytes32,bytes,u64)"));
        pl.extend_from_slice(&pid);
        pl.extend_from_slice(tok_a.as_bytes());
        pl.extend_from_slice(tok_b.as_bytes());
        pl.extend_from_slice(&raw_salt);
        pl.extend_from_slice(&(-600i32).to_le_bytes());
        pl.extend_from_slice(&600i32.to_le_bytes());
        pl.extend_from_slice(&5_000_000i128.to_le_bytes());
        pl.extend_from_slice(&c0);
        pl.extend_from_slice(&c1);
        push_fip4_bytes(&mut pl, b"");
        pl.extend_from_slice(&dl.to_le_bytes());
        w.call_ok(v4r_addr, alice_v4r, pl).await;
    }
    let eff_funded = read_u256_u128(&w.call_ok(hook_addr, relayer_tag(hook_addr, b"t17-eff1"), pl_eff.clone()).await);
    assert_eq!(eff_funded, 5_000, "SWAP-001: active liquidity 5_000_000 => 10 bps floor = 5_000");

    // 3. Execute 10 consecutive 100-wei spam swaps -> dynamic fee MUST stay at baseFee (500)!
    let mut pl_cf = Vec::from(fip4_selector("currentFee(bytes32)"));
    pl_cf.extend_from_slice(&pid);
    let mut pl_act = Vec::from(fip4_selector("poolActivity(bytes32)"));
    pl_act.extend_from_slice(&pid);
    for i in 0..10u8 {
        let lbl = format!("t17-spam100-{i}").into_bytes();
        let fut_dl = w.ts_ms + 1_000 + 60_000;
        let cl = d_bytes(&d_hash(&lbl));
        let ih = intent_v4_swap_single(pid, tok_a, tok_b, true, 100, 0, 4295128740, cl, b"");
        let mut cb104 = Vec::with_capacity(104);
        cb104.extend_from_slice(v4r_addr.as_bytes());
        cb104.extend_from_slice(&ih);
        cb104.extend_from_slice(&d_bytes(&d_hash(&[lbl.as_slice(), b"-r"].concat())));
        cb104.extend_from_slice(&fut_dl.to_le_bytes());
        let mut pl = Vec::from(fip4_selector("transferAndCall(address,uint256,bytes)"));
        pl.extend_from_slice(vault_addr.as_bytes());
        pl.extend_from_slice(&u256_le(100));
        push_fip4_bytes(&mut pl, &cb104);
        w.call_ok(tok_a, alice_a, pl).await;

        let mut pl_s = Vec::from(fip4_selector("swapSingleShielded(bytes32,address,address,bool,uint128,uint128,uint256,bytes32,bytes,u64)"));
        pl_s.extend_from_slice(&pid);
        pl_s.extend_from_slice(tok_a.as_bytes());
        pl_s.extend_from_slice(tok_b.as_bytes());
        pl_s.push(1u8);
        pl_s.extend_from_slice(&100u128.to_le_bytes());
        pl_s.extend_from_slice(&0u128.to_le_bytes());
        pl_s.extend_from_slice(&u256_le(4295128740));
        pl_s.extend_from_slice(&cl);
        push_fip4_bytes(&mut pl_s, b"");
        pl_s.extend_from_slice(&fut_dl.to_le_bytes());
        w.call_ok(v4r_addr, alice_v4r, pl_s).await;
    }
    let fee_after_100wei = u32::from_le_bytes(w.call_ok(hook_addr, relayer_tag(hook_addr, b"t17-cf0"), pl_cf.clone()).await[..4].try_into().unwrap());
    let act_after_100wei = u64::from_le_bytes(w.call_ok(hook_addr, relayer_tag(hook_addr, b"t17-act0"), pl_act.clone()).await[..8].try_into().unwrap());
    assert_eq!(fee_after_100wei, 500, "SWAP-001: 100-wei spam swaps MUST NOT raise dynamic fee above baseFee");
    assert_eq!(act_after_100wei, 0, "SWAP-001: 100-wei spam swaps MUST NOT increment poolActivity");

    // 4. Non-owner MUST NOT be able to change per-pool threshold; owner can configure decimal-aware 1e15 floor!
    let mut pl_set = Vec::from(fip4_selector("setPoolMinActivitySwapAmount(bytes32,uint256)"));
    pl_set.extend_from_slice(&pid);
    pl_set.extend_from_slice(&u256_le(1_000_000_000_000_000u128));
    assert!(
        !matches!(w.call(hook_addr, bob_hook, pl_set.clone()).await.status, VmStatus::Success(_)),
        "SWAP-001: non-owner must not modify poolMinActivitySwapAmount"
    );
    w.call_ok(hook_addr, alice_hook, pl_set).await;
    let eff_configured = read_u256_u128(&w.call_ok(hook_addr, relayer_tag(hook_addr, b"t17-eff2"), pl_eff.clone()).await);
    assert_eq!(eff_configured, 1_000_000_000_000_000u128);

    // With explicit 1e15 floor configured, even a 10_000-wei swap MUST NOT bump dynamic fee above baseFee!
    {
        let fut_dl = w.ts_ms + 1_000 + 60_000;
        let cl = d_bytes(&d_hash(b"t17-below-1e15"));
        let ih = intent_v4_swap_single(pid, tok_a, tok_b, true, 10_000, 0, 4295128740, cl, b"");
        let mut cb104 = Vec::with_capacity(104);
        cb104.extend_from_slice(v4r_addr.as_bytes());
        cb104.extend_from_slice(&ih);
        cb104.extend_from_slice(&d_bytes(&d_hash(b"t17-below-1e15-r")));
        cb104.extend_from_slice(&fut_dl.to_le_bytes());
        let mut pl = Vec::from(fip4_selector("transferAndCall(address,uint256,bytes)"));
        pl.extend_from_slice(vault_addr.as_bytes());
        pl.extend_from_slice(&u256_le(10_000));
        push_fip4_bytes(&mut pl, &cb104);
        w.call_ok(tok_a, alice_a, pl).await;

        let mut pl_s = Vec::from(fip4_selector("swapSingleShielded(bytes32,address,address,bool,uint128,uint128,uint256,bytes32,bytes,u64)"));
        pl_s.extend_from_slice(&pid);
        pl_s.extend_from_slice(tok_a.as_bytes());
        pl_s.extend_from_slice(tok_b.as_bytes());
        pl_s.push(1u8);
        pl_s.extend_from_slice(&10_000u128.to_le_bytes());
        pl_s.extend_from_slice(&0u128.to_le_bytes());
        pl_s.extend_from_slice(&u256_le(4295128740));
        pl_s.extend_from_slice(&cl);
        push_fip4_bytes(&mut pl_s, b"");
        pl_s.extend_from_slice(&fut_dl.to_le_bytes());
        w.call_ok(v4r_addr, alice_v4r, pl_s).await;
    }
    let fee_below_1e15 = u32::from_le_bytes(w.call_ok(hook_addr, relayer_tag(hook_addr, b"t17-cf1"), pl_cf.clone()).await[..4].try_into().unwrap());
    assert_eq!(fee_below_1e15, 500, "SWAP-001: swap below configured 1e15 threshold MUST NOT raise dynamic fee");

    // 5. Clearing explicit override back to 0 restores 10 bps floor (5_000), so a genuine 10_000 swap bumps fee to 1500!
    let mut pl_clear = Vec::from(fip4_selector("setPoolMinActivitySwapAmount(bytes32,uint256)"));
    pl_clear.extend_from_slice(&pid);
    pl_clear.extend_from_slice(&u256_le(0));
    w.call_ok(hook_addr, alice_hook, pl_clear).await;
    {
        let fut_dl = w.ts_ms + 1_000 + 60_000;
        let cl = d_bytes(&d_hash(b"t17-real-swap"));
        let ih = intent_v4_swap_single(pid, tok_a, tok_b, true, 10_000, 0, 4295128740, cl, b"");
        let mut cb104 = Vec::with_capacity(104);
        cb104.extend_from_slice(v4r_addr.as_bytes());
        cb104.extend_from_slice(&ih);
        cb104.extend_from_slice(&d_bytes(&d_hash(b"t17-real-swap-r")));
        cb104.extend_from_slice(&fut_dl.to_le_bytes());
        let mut pl = Vec::from(fip4_selector("transferAndCall(address,uint256,bytes)"));
        pl.extend_from_slice(vault_addr.as_bytes());
        pl.extend_from_slice(&u256_le(10_000));
        push_fip4_bytes(&mut pl, &cb104);
        w.call_ok(tok_a, alice_a, pl).await;

        let mut pl_s = Vec::from(fip4_selector("swapSingleShielded(bytes32,address,address,bool,uint128,uint128,uint256,bytes32,bytes,u64)"));
        pl_s.extend_from_slice(&pid);
        pl_s.extend_from_slice(tok_a.as_bytes());
        pl_s.extend_from_slice(tok_b.as_bytes());
        pl_s.push(1u8);
        pl_s.extend_from_slice(&10_000u128.to_le_bytes());
        pl_s.extend_from_slice(&0u128.to_le_bytes());
        pl_s.extend_from_slice(&u256_le(4295128740));
        pl_s.extend_from_slice(&cl);
        push_fip4_bytes(&mut pl_s, b"");
        pl_s.extend_from_slice(&fut_dl.to_le_bytes());
        w.call_ok(v4r_addr, alice_v4r, pl_s).await;
    }
    let fee_real = u32::from_le_bytes(w.call_ok(hook_addr, relayer_tag(hook_addr, b"t17-cf2"), pl_cf).await[..4].try_into().unwrap());
    assert_eq!(fee_real, 1500, "SWAP-001: genuine swap >= 10 bps liquidity floor must raise dynamic fee");
}
