//! Live Maranaia Testnet (Chain 4314) Deployer for FortSwap RI (Shielded Uniswap V2 / V3 / V4).
//!
//! Usage:
//!   FORT_DEPLOY_SEED_HEX=<64-hex> cargo run --release --bin deploy_maranaia -- --print-address
//!   FORT_DEPLOY_SEED_HEX=<64-hex> cargo run --release --bin deploy_maranaia -- --deploy
//!
//! Never prints or persists the master seed. Uses Protocol V12+ `FORTDEP1` creator-locked
//! deployment envelopes + creator-only `0x00000000` `init` calls, verifies live `FRC-165`
//! interfaces via `fort_call`, creates live reference V2 Pair, V3 Pool, and V4 Singleton Pool
//! pairing live `tFRC20` (FRC-20) with `sUSD` (ShieldedFRC34Token, FRC-34 + IFRC34Escrow),
//! and writes `deployments/maranaia-4314.json`.

use forc::{compile_for_with_imports, CompileOutput, StorageTarget};
use fort_crypto::{
    compute_value_commitment, derive_tag40, fip4_selector, koala_digest_to_bytes32, random_bytes,
    sha3_256, Address, EncryptedNote, ShieldedNote, ShieldedWallet, SpendWitness,
    StarkShieldedEngine, DOM_SPEND_PK, NATIVE_FORT_ASSET_ID,
};
use fort_node::types::{
    ShieldedTxBody, TxBody, TxEnvelope, TxKind, TxWitness,
};
use fort_state::NoteCommitmentTree;
use fort_vm::MAX_DEPLOY_CODE_BYTES;
use fort_zk::koala::{bytes32_to_koala_hashed, p2_sponge};
use serde_json::{json, Value};
use std::io::Write;
use std::path::PathBuf;
use std::process::Command;

const CHAIN_ID: u64 = 4314;
/// Canonical v0.9.5 Maranaia Testnet (Chain 4314, Protocol V18) genesis hash.
const MARANAIA_V095_GENESIS_HASH_HEX: &str =
    "c75bd28546165c461e1d2d49f44cfd314a4e84cbd72f27852d20c3012bd5f5c7";
const DEFAULT_RPC: &str = "https://rpc.testnet-maranaia.fortitude.grexie.com";
const LIVE_TFRC20_ADDR: &str = "fort1t3quaxxvfrmlk9rtvftddn7wv7khzfsdntv76tq7wnvpz77vhdpq2cy7kj";
const LIVE_SPRV_ADDR: &str = "fort10dsd0e8dcrxlhzct95d588gruu3nusvjz0dkdlame4mkteyqm00stc3jd0";
const FORTSCAN_BASE: &str = "https://fortscan.grexie.com";

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .to_path_buf()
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
        compiled.solid_bytes.len() <= MAX_DEPLOY_CODE_BYTES,
        "{rel_path} .solid exceeds consensus deploy cap ({MAX_DEPLOY_CODE_BYTES} bytes): {} bytes",
        compiled.solid_bytes.len()
    );
    compiled
}

fn push_fip4_bytes(buf: &mut Vec<u8>, data: &[u8]) {
    buf.extend_from_slice(&(data.len() as u16).to_le_bytes());
    buf.extend_from_slice(data);
}

fn u256_le(v: u128) -> [u8; 32] {
    let mut b = [0u8; 32];
    b[..16].copy_from_slice(&v.to_le_bytes());
    b
}

fn sort_currencies(a: Address, b: Address) -> (Address, Address) {
    // Forlica `uint256(address)` compares big-endian 32-byte words.
    if a.as_bytes() < b.as_bytes() {
        (a, b)
    } else {
        (b, a)
    }
}

fn fmt_tx_hash(v: &Value) -> String {
    if let Some(s) = v.as_str() {
        s.trim_start_matches("0x").to_string()
    } else if let Some(arr) = v.as_array() {
        let bytes: Vec<u8> = arr.iter().map(|x| x.as_u64().unwrap() as u8).collect();
        hex::encode(bytes)
    } else {
        v.to_string()
    }
}

struct LiveDeployer {
    rpc: String,
    wallet: ShieldedWallet,
    genesis: [u8; 32],
    tree: NoteCommitmentTree,
    cursor: u64,
    cur_leaf: u64,
    cur_note: ShieldedNote,
    cur_nf: [u8; 32],
    salt_tag: String,
}

impl LiveDeployer {
    fn curl_get(&self, path: &str) -> Value {
        let out = Command::new("curl")
            .args(["-fsS", &format!("{}{path}", self.rpc)])
            .output()
            .expect("curl get");
        assert!(
            out.status.success(),
            "GET {path} failed: {} {}",
            String::from_utf8_lossy(&out.stderr),
            String::from_utf8_lossy(&out.stdout)
        );
        serde_json::from_slice(&out.stdout).expect("parse json")
    }

    fn curl_post(&self, path: &str, body: &Value) -> Value {
        let raw = serde_json::to_string(body).unwrap();
        for attempt in 1..=6 {
            let mut child = Command::new("curl")
                .args([
                    "-sS",
                    "-w",
                    "\n__HTTP_CODE__%{http_code}",
                    "-X",
                    "POST",
                    "-H",
                    "Content-Type: application/json",
                    "--data-binary",
                    "@-",
                    &format!("{}{path}", self.rpc),
                ])
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .spawn()
                .expect("spawn curl");
            child.stdin.as_mut().unwrap().write_all(raw.as_bytes()).unwrap();
            let out = child.wait_with_output().unwrap();
            let stdout = String::from_utf8_lossy(&out.stdout);
            let (resp_body, code_str) = stdout
                .rsplit_once("\n__HTTP_CODE__")
                .unwrap_or((&stdout, "0"));
            let code: u16 = code_str.trim().parse().unwrap_or(0);
            if (200..300).contains(&code) {
                return serde_json::from_str(resp_body).unwrap_or_else(|e| {
                    panic!("POST {path} invalid json ({code}): {e} body={resp_body}")
                });
            }
            if attempt < 6
                && (resp_body.contains("anchor")
                    || resp_body.contains("unknown")
                    || resp_body.contains("not found")
                    || resp_body.contains("not awaiting creator initialization")
                    || resp_body.contains("ContractCodeMissing")
                    || code == 429
                    || code >= 500)
            {
                eprintln!("  retry {attempt}/6 POST {path} ({code}): {resp_body}");
                std::thread::sleep(std::time::Duration::from_millis(800));
                continue;
            }
            panic!(
                "POST {path} failed HTTP {code}: body={resp_body} stderr={}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
        unreachable!()
    }

    fn fetch_live_genesis_hash(rpc: &str) -> [u8; 32] {
        let out = Command::new("curl")
            .args(["-fsS", &format!("{rpc}/status")])
            .output();
        if let Ok(out) = out {
            if out.status.success() {
                if let Ok(status) = serde_json::from_slice::<Value>(&out.stdout) {
                    let parsed: Option<[u8; 32]> = status
                        .get("genesis_hash")
                        .and_then(|v| {
                            if let Some(s) = v.as_str() {
                                let raw = hex::decode(s.trim().trim_start_matches("0x")).ok()?;
                                raw.try_into().ok()
                            } else if let Some(arr) = v.as_array() {
                                let raw: Option<Vec<u8>> = arr
                                    .iter()
                                    .map(|x| x.as_u64().and_then(|n| u8::try_from(n).ok()))
                                    .collect();
                                raw?.try_into().ok()
                            } else {
                                None
                            }
                        });
                    if let Some(gh) = parsed {
                        if gh != [0u8; 32] {
                            println!("LIVE_GENESIS_HASH (from /status): 0x{}", hex::encode(gh));
                            return gh;
                        }
                    }
                }
            }
        }
        let fallback: [u8; 32] = hex::decode(MARANAIA_V095_GENESIS_HASH_HEX)
            .expect("valid v0.9.5 Maranaia genesis hex")
            .try_into()
            .expect("32-byte genesis hash");
        println!(
            "FALLBACK_GENESIS_HASH (/status omitted genesis_hash, using v0.9.5 Maranaia canonical): 0x{}",
            hex::encode(fallback)
        );
        fallback
    }

    fn new(rpc: String, wallet: ShieldedWallet, salt_tag: String) -> Self {
        let genesis = Self::fetch_live_genesis_hash(&rpc);
        let mut tree = NoteCommitmentTree::new();
        let mut cursor = 0u64;
        let mut owned = Vec::new();
        loop {
            let out = Command::new("curl")
                .args(["-fsS", &format!("{rpc}/notes?from={cursor}&limit=200")])
                .output()
                .expect("curl get /notes");
            assert!(out.status.success(), "GET /notes failed");
            let resp: Value = serde_json::from_slice(&out.stdout).expect("parse json");
            let list = resp
                .as_array()
                .or_else(|| resp["notes"].as_array())
                .cloned()
                .unwrap_or_default();
            if list.is_empty() {
                break;
            }
            for rec in &list {
                let leaf_index = rec["leaf_index"].as_u64().unwrap();
                let cm: [u8; 32] = if let Some(s) = rec["commitment"].as_str() {
                    hex::decode(s.trim_start_matches("0x"))
                        .unwrap()
                        .try_into()
                        .unwrap()
                } else {
                    rec["commitment"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|v| v.as_u64().unwrap() as u8)
                        .collect::<Vec<_>>()
                        .try_into()
                        .unwrap()
                };
                let idx = tree.append(cm);
                assert_eq!(idx, leaf_index, "note tree leaf index mismatch");
                if let Ok(enc) =
                    serde_json::from_value::<EncryptedNote>(rec["encrypted_note"].clone())
                {
                    if let Some(note) = wallet.try_open_note(&cm, &enc) {
                        if note.asset_id == NATIVE_FORT_ASSET_ID && note.value >= 10_000_000_000_000
                        {
                            let nf = wallet.nullifier_for(&note);
                            owned.push((leaf_index, note, nf));
                        }
                    }
                }
                cursor = leaf_index + 1;
            }
            if list.len() < 200 {
                break;
            }
        }
        let mut chosen = None;
        for (leaf_idx, note, nf) in owned.into_iter().rev() {
            let out = Command::new("curl")
                .args(["-fsS", &format!("{rpc}/nullifier/{}", hex::encode(nf))])
                .output()
                .expect("curl get /nullifier");
            let nf_resp: Value = serde_json::from_slice(&out.stdout).expect("parse json");
            if !nf_resp["spent"].as_bool().unwrap_or(true) {
                chosen = Some((leaf_idx, note, nf));
                break;
            }
        }
        let (leaf, note, nf) =
            chosen.expect("no unspent shielded native FORT note found for deploy wallet");
        println!(
            "FUNDED_NOTE leaf={leaf} value={} atomic ({:.6} FORT)",
            note.value,
            (note.value as f64) / 1e18
        );
        Self {
            rpc,
            wallet,
            genesis,
            tree,
            cursor,
            cur_leaf: leaf,
            cur_note: note,
            cur_nf: nf,
            salt_tag,
        }
    }

    fn sync_notes(&mut self, min_value: u128) -> Vec<(u64, ShieldedNote, [u8; 32])> {
        let mut found = Vec::new();
        loop {
            let resp = self.curl_get(&format!("/notes?from={}&limit=200", self.cursor));
            let list = resp
                .as_array()
                .or_else(|| resp["notes"].as_array())
                .cloned()
                .unwrap_or_default();
            if list.is_empty() {
                break;
            }
            for rec in &list {
                let leaf_index = rec["leaf_index"].as_u64().unwrap();
                let cm: [u8; 32] = if let Some(s) = rec["commitment"].as_str() {
                    hex::decode(s.trim_start_matches("0x"))
                        .unwrap()
                        .try_into()
                        .unwrap()
                } else {
                    rec["commitment"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|v| v.as_u64().unwrap() as u8)
                        .collect::<Vec<_>>()
                        .try_into()
                        .unwrap()
                };
                let idx = self.tree.append(cm);
                assert_eq!(idx, leaf_index, "note tree leaf index mismatch");
                if let Ok(enc) =
                    serde_json::from_value::<EncryptedNote>(rec["encrypted_note"].clone())
                {
                    if let Some(note) = self.wallet.try_open_note(&cm, &enc) {
                        if note.asset_id == NATIVE_FORT_ASSET_ID && note.value >= min_value {
                            let nf = self.wallet.nullifier_for(&note);
                            found.push((leaf_index, note, nf));
                        }
                    }
                }
                self.cursor = leaf_index + 1;
            }
            if list.len() < 200 {
                break;
            }
        }
        found
    }

    fn send_tx(
        &mut self,
        target: Option<Address>,
        deploy_salt: Option<[u8; 32]>,
        tag_salt: Option<[u8; 32]>,
        gas_limit: u64,
        fee: u128,
        attached: u128,
        payload: Vec<u8>,
    ) -> Value {
        let safe_fee = fee.max(
            (gas_limit as u128)
                .saturating_mul(1_100_000)
                .saturating_add(300_000_000_000)
                .saturating_add((payload.len() as u128).saturating_mul(1_000_000)),
        );
        let fee = safe_fee;
        let path = self.tree.merkle_path(self.cur_leaf).expect("merkle path");
        let anchor_root = self.tree.root();
        let change = self
            .cur_note
            .value
            .checked_sub(fee + attached)
            .expect("insufficient shielded FORT balance for fee");
        let (out_change, enc_change) = EncryptedNote::seal(
            &self.wallet.payment_address(),
            change,
            NATIVE_FORT_ASSET_ID,
            b"fortswap-chg",
        )
        .unwrap();
        let (out_decoy, enc_decoy) = EncryptedNote::seal_decoy().unwrap();
        let (dummy_sw, nf1) = self.wallet.dummy_spend().unwrap();
        let val_blinding = random_bytes::<32>().unwrap();
        let val_cm = compute_value_commitment(attached, &val_blinding);
        let scope_addr = target.unwrap_or(Address::ZERO);
        let caller_tag = self.wallet.derive_caller_tag(&scope_addr, tag_salt);
        let body = TxBody {
            chain_id: CHAIN_ID,
            gas_limit,
            gas_price: 100,
            read_set: vec![],
            write_set: vec![],
            kind: TxKind::Shielded(ShieldedTxBody {
                anchor_root,
                nullifiers: vec![self.cur_nf, nf1],
                output_commitments: vec![out_change.commitment(), out_decoy.commitment()],
                encrypted_notes: vec![enc_change, enc_decoy],
                attached_value_commitment: val_cm,
                disclosed_value: if attached > 0 { Some(attached) } else { None },
                has_mode_b_deposit: false,
                fee,
                caller_tag,
                target_contract: target,
                deploy_salt,
                payload,
                fee_sponsor: None,
            }),
        };
        let pub_inputs = body.shielded_public_inputs(self.genesis).unwrap();
        let proof = StarkShieldedEngine::prove(
            &self.wallet,
            &[SpendWitness::real(self.cur_note.clone(), path), dummy_sw],
            &[out_change.clone(), out_decoy],
            attached,
            &val_blinding,
            tag_salt,
            &pub_inputs,
        )
        .unwrap();
        let env = TxEnvelope {
            body,
            witness: TxWitness::Shielded(proof),
        };
        let sub = self.curl_post("/tx", &serde_json::to_value(&env).unwrap());
        let txh = sub["tx_hash"]
            .as_str()
            .unwrap_or_else(|| panic!("tx submit failed: {sub}"))
            .to_string();

        let mut receipt = None;
        for _ in 0..80 {
            let out = Command::new("curl")
                .args(["-sS", &format!("{}/receipt/{txh}", self.rpc)])
                .output()
                .unwrap();
            if let Ok(r) = serde_json::from_slice::<Value>(&out.stdout) {
                if r.get("success").is_some() {
                    receipt = Some(r);
                    break;
                }
            }
            std::thread::sleep(std::time::Duration::from_millis(400));
        }
        let rcpt = receipt.unwrap_or_else(|| panic!("timeout waiting for receipt {txh}"));
        assert_eq!(
            rcpt["success"].as_bool(),
            Some(true),
            "tx {txh} failed: {rcpt}"
        );

        let mut next = None;
        for _ in 0..20 {
            let newly = self.sync_notes(0);
            if let Some(found) = newly
                .into_iter()
                .find(|(_, n, _)| n.commitment() == out_change.commitment())
            {
                next = Some(found);
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(250));
        }
        let (leaf, note, nf) = next.expect("change note not found in /notes");
        self.cur_leaf = leaf;
        self.cur_note = note;
        self.cur_nf = nf;
        rcpt
    }

    /// Deploys a contract via FORTDEP1 creator-locked envelope and optionally invokes `0x00000000 || init_args`.
    fn deploy_contract(
        &mut self,
        label: &str,
        rel_path: &str,
        init_args: Option<Vec<u8>>,
    ) -> (Address, Value) {
        let compiled = compile_contract(rel_path);
        let wasm = &compiled.solid_bytes;
        // On-chain `prepare_contract_onchain` unwraps `.solid` envelopes to `component_bytes`,
        // so `prepared.code_hash` is `sha3_256(&compiled.component_wasm)`.
        let code_hash = sha3_256(&compiled.component_wasm);
        let deploy_salt = sha3_256(
            format!("fortswap-ri:{}:{label}:deploy:v1", self.salt_tag).as_bytes(),
        );
        let creator_salt = sha3_256(
            format!("fortswap-ri:{}:{label}:creator:v1", self.salt_tag).as_bytes(),
        );
        let deploy_tag = self.wallet.derive_caller_tag(&Address::ZERO, Some(creator_salt));
        let contract_addr = Address::derive_contract(&deploy_tag, &deploy_salt, &code_hash);
        let bech32 = contract_addr.to_bech32m();

        let (payload, has_init) = if init_args.is_some() {
            let creator_contract_tag = self.wallet.derive_caller_tag(&contract_addr, None);
            let mut env = Vec::with_capacity(8 + 32 + wasm.len());
            env.extend_from_slice(b"FORTDEP1");
            env.extend_from_slice(&creator_contract_tag);
            env.extend_from_slice(wasm);
            (env, true)
        } else {
            (wasm.clone(), false)
        };

        let deploy_fee =
            250_000_000_000u128 + (payload.len() as u128) * 1_000_000 + 25_000_000_000;
        let dep_rcpt = self.send_tx(
            None,
            Some(deploy_salt),
            Some(creator_salt),
            5_000_000,
            deploy_fee,
            0,
            payload,
        );
        assert_eq!(
            dep_rcpt["deployed_contract"].as_str(),
            Some(bech32.as_str()),
            "deployed address mismatch for {label}"
        );
        let dep_tx = fmt_tx_hash(&dep_rcpt["tx_hash"]);
        let dep_block = dep_rcpt["block_height"].as_u64().unwrap_or(0);
        println!(
            "DEPLOYED {label:<34} addr={bech32} size={}B circuits={} block={dep_block} tx={dep_tx}",
            wasm.len(),
            compiled.circuits.len()
        );

        let mut init_tx = Value::Null;
        let mut init_block = Value::Null;
        if let Some(args) = init_args {
            let mut pl = Vec::with_capacity(4 + args.len());
            pl.extend_from_slice(&[0, 0, 0, 0]);
            pl.extend_from_slice(&args);
            let init_rcpt = self.send_tx(
                Some(contract_addr),
                None,
                None,
                5_000_000,
                500_000_000_000,
                0,
                pl,
            );
            let itx = fmt_tx_hash(&init_rcpt["tx_hash"]);
            let iblk = init_rcpt["block_height"].as_u64().unwrap_or(0);
            println!("  INIT   {label:<34} block={iblk} tx={itx}");
            init_tx = json!(itx);
            init_block = json!(iblk);
        }

        let record = json!({
            "source": rel_path,
            "address": bech32,
            "address_hex": format!("0x{}", hex::encode(contract_addr.as_bytes())),
            "code_hash": format!("0x{}", hex::encode(code_hash)),
            "solid_bytes": wasm.len(),
            "l2_circuits": compiled.circuits.len(),
            "deploy_tx": dep_tx,
            "deploy_block": dep_block,
            "creator_locked_init": has_init,
            "init_tx": init_tx,
            "init_block": init_block,
            "fortscan_contract": format!("{FORTSCAN_BASE}/address/{bech32}"),
            "fortscan_deploy_tx": format!("{FORTSCAN_BASE}/tx/{dep_tx}")
        });
        (contract_addr, record)
    }

    fn static_call(&self, to: Address, data: &[u8]) -> Vec<u8> {
        let body = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "fort_call",
            "params": [{
                "to": to.to_bech32m(),
                "data": format!("0x{}", hex::encode(data)),
            }, "latest"]
        });
        for attempt in 1..=6 {
            let resp = self.curl_post("/rpc", &body);
            if let Some(out_hex) = resp["result"]["output_hex"].as_str() {
                return hex::decode(out_hex.trim_start_matches("0x")).expect("hex output");
            }
            if attempt < 6 {
                std::thread::sleep(std::time::Duration::from_millis(800));
                continue;
            }
            panic!("fort_call failed on {}: {resp}", to.to_bech32m());
        }
        unreachable!()
    }

    fn call_contract(&mut self, to: Address, data: Vec<u8>, gas_limit: u64) -> Value {
        self.send_tx(
            Some(to),
            None,
            None,
            gas_limit,
            1_000_000_000_000,
            0,
            data,
        )
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let seed_hex = std::env::var("FORT_DEPLOY_SEED_HEX")
        .expect("set FORT_DEPLOY_SEED_HEX (64 hex chars)");
    let seed32: [u8; 32] = hex::decode(seed_hex.trim())
        .expect("valid hex")
        .try_into()
        .expect("32-byte seed");
    let wallet = ShieldedWallet::from_master_seed(&seed32).unwrap();

    if args.iter().any(|a| a == "--print-address") {
        println!("{}", wallet.payment_address().to_forts2().expect("forts2"));
        return;
    }
    if !args.iter().any(|a| a == "--deploy") {
        eprintln!("Usage: deploy_maranaia --print-address | --deploy");
        std::process::exit(2);
    }

    let rpc = std::env::var("FORT_RPC_URL").unwrap_or_else(|_| DEFAULT_RPC.to_string());
    let salt_tag = std::env::var("FORT_SALT_TAG").unwrap_or_else(|_| "maranaia-v1".to_string());
    let mut d = LiveDeployer::new(rpc.clone(), wallet, salt_tag.clone());

    let mut contracts = serde_json::Map::new();
    let genesis = d.genesis;

    // 1. WFORT (Immutable Wrapped Native FORT, FIP-115 custody + IFRC20 + IFRC20Push + IFRC2634ScopedPermit)
    let mut init_wfort = Vec::new();
    init_wfort.extend_from_slice(&CHAIN_ID.to_le_bytes());
    init_wfort.extend_from_slice(&genesis);
    let (wfort_addr, rec) = d.deploy_contract(
        "WFORT",
        "contracts/tokens/WFORT.for",
        Some(init_wfort),
    );
    contracts.insert("WFORT".into(), rec);

    // 2. ScopedPermitFRC20 ("FortSwap Permit USD", symbol "pUSD", canonical FRC-20 + FRC-2634 Scoped Permit)
    let pusd_code = compile_contract("contracts/tokens/ScopedPermitFRC20.for");
    let pusd_deploy_salt =
        sha3_256(format!("fortswap-ri:{salt_tag}:ScopedPermitFRC20_pUSD:deploy:v1").as_bytes());
    let pusd_creator_salt =
        sha3_256(format!("fortswap-ri:{salt_tag}:ScopedPermitFRC20_pUSD:creator:v1").as_bytes());
    let pusd_dtag = d
        .wallet
        .derive_caller_tag(&Address::ZERO, Some(pusd_creator_salt));
    let pusd_pred = Address::derive_contract(
        &pusd_dtag,
        &pusd_deploy_salt,
        &sha3_256(&pusd_code.component_wasm),
    );
    let pusd_holder_tag = d.wallet.derive_caller_tag(&pusd_pred, None);
    let pusd_holder_tag40 = derive_tag40(pusd_holder_tag, CHAIN_ID, pusd_pred);
    let mut init_pusd = Vec::new();
    push_fip4_bytes(&mut init_pusd, b"FortSwap Permit USD");
    push_fip4_bytes(&mut init_pusd, b"pUSD");
    init_pusd.push(6u8);
    push_fip4_bytes(&mut init_pusd, b"https://fortitude.grexie.com/logo.png");
    init_pusd.extend_from_slice(&u256_le(1_000_000_000_000u128));
    init_pusd.extend_from_slice(&pusd_holder_tag40);
    init_pusd.extend_from_slice(&CHAIN_ID.to_le_bytes());
    init_pusd.extend_from_slice(&genesis);
    let (pusd_addr, rec) = d.deploy_contract(
        "ScopedPermitFRC20_pUSD",
        "contracts/tokens/ScopedPermitFRC20.for",
        Some(init_pusd),
    );
    assert_eq!(pusd_addr, pusd_pred);
    contracts.insert("ScopedPermitFRC20".into(), rec);

    // 3. ShieldedAssetVault (100% trustless, zero steward key, chainId + genesisHash bound)
    let mut init_vault = Vec::new();
    init_vault.extend_from_slice(&CHAIN_ID.to_le_bytes());
    init_vault.extend_from_slice(&genesis);
    let (vault_addr, rec) = d.deploy_contract(
        "ShieldedAssetVault",
        "contracts/core/ShieldedAssetVault.for",
        Some(init_vault),
    );
    contracts.insert("ShieldedAssetVault".into(), rec);

    // 4. FortSwapMathEngine (stateless pure math service, no constructor)
    let (math_addr, rec) = d.deploy_contract(
        "FortSwapMathEngine",
        "contracts/v4/FortSwapMathEngine.for",
        None,
    );
    contracts.insert("FortSwapMathEngine".into(), rec);

    // 5. FortSwapV2Pair (implementation template for FORTCLN1 cloning)
    let (v2_pair_impl, rec) = d.deploy_contract(
        "FortSwapV2PairImpl",
        "contracts/v2/FortSwapV2Pair.for",
        None,
    );
    contracts.insert("FortSwapV2PairImpl".into(), rec);

    // 6. FortSwapV2Factory
    let v2_factory_code = compile_contract("contracts/v2/FortSwapV2Factory.for");
    let v2_factory_deploy_salt =
        sha3_256(format!("fortswap-ri:{salt_tag}:FortSwapV2Factory:deploy:v1").as_bytes());
    let v2_factory_creator_salt =
        sha3_256(format!("fortswap-ri:{salt_tag}:FortSwapV2Factory:creator:v1").as_bytes());
    let v2_factory_dtag = d
        .wallet
        .derive_caller_tag(&Address::ZERO, Some(v2_factory_creator_salt));
    let v2_factory_pred = Address::derive_contract(
        &v2_factory_dtag,
        &v2_factory_deploy_salt,
        &sha3_256(&v2_factory_code.component_wasm),
    );
    let v2_setter_tag = d.wallet.derive_caller_tag(&v2_factory_pred, None);
    let v2_setter_tag40 = derive_tag40(v2_setter_tag, CHAIN_ID, v2_factory_pred);
    let mut init_v2f = Vec::new();
    init_v2f.extend_from_slice(&v2_setter_tag40);
    init_v2f.extend_from_slice(vault_addr.as_bytes());
    init_v2f.extend_from_slice(v2_pair_impl.as_bytes());
    init_v2f.extend_from_slice(&CHAIN_ID.to_le_bytes());
    init_v2f.extend_from_slice(&d.genesis);
    let (v2_factory_addr, rec) = d.deploy_contract(
        "FortSwapV2Factory",
        "contracts/v2/FortSwapV2Factory.for",
        Some(init_v2f),
    );
    assert_eq!(v2_factory_addr, v2_factory_pred);
    contracts.insert("FortSwapV2Factory".into(), rec);

    // 7. FortSwapV2Router (wired to FortSwapV2Factory, ShieldedAssetVault, and immutable WFORT)
    let mut init_v2r = Vec::new();
    init_v2r.extend_from_slice(v2_factory_addr.as_bytes());
    init_v2r.extend_from_slice(vault_addr.as_bytes());
    init_v2r.extend_from_slice(wfort_addr.as_bytes());
    let (_v2_router_addr, rec) = d.deploy_contract(
        "FortSwapV2Router",
        "contracts/v2/FortSwapV2Router.for",
        Some(init_v2r),
    );
    contracts.insert("FortSwapV2Router".into(), rec);

    // 8. FortSwapV3Pool (implementation template for FORTCLN1 cloning)
    let (v3_pool_impl, rec) = d.deploy_contract(
        "FortSwapV3PoolImpl",
        "contracts/v3/FortSwapV3Pool.for",
        None,
    );
    contracts.insert("FortSwapV3PoolImpl".into(), rec);

    // 9. FortSwapV3Factory
    let v3_factory_code = compile_contract("contracts/v3/FortSwapV3Factory.for");
    let v3_factory_deploy_salt =
        sha3_256(format!("fortswap-ri:{salt_tag}:FortSwapV3Factory:deploy:v1").as_bytes());
    let v3_factory_creator_salt =
        sha3_256(format!("fortswap-ri:{salt_tag}:FortSwapV3Factory:creator:v1").as_bytes());
    let v3_factory_dtag = d
        .wallet
        .derive_caller_tag(&Address::ZERO, Some(v3_factory_creator_salt));
    let v3_factory_pred = Address::derive_contract(
        &v3_factory_dtag,
        &v3_factory_deploy_salt,
        &sha3_256(&v3_factory_code.component_wasm),
    );
    let v3_owner_tag = d.wallet.derive_caller_tag(&v3_factory_pred, None);
    let v3_owner_tag40 = derive_tag40(v3_owner_tag, CHAIN_ID, v3_factory_pred);
    let mut init_v3f = Vec::new();
    init_v3f.extend_from_slice(&v3_owner_tag40);
    init_v3f.extend_from_slice(vault_addr.as_bytes());
    init_v3f.extend_from_slice(v3_pool_impl.as_bytes());
    init_v3f.extend_from_slice(&CHAIN_ID.to_le_bytes());
    let (v3_factory_addr, rec) = d.deploy_contract(
        "FortSwapV3Factory",
        "contracts/v3/FortSwapV3Factory.for",
        Some(init_v3f),
    );
    assert_eq!(v3_factory_addr, v3_factory_pred);
    contracts.insert("FortSwapV3Factory".into(), rec);

    // 10. FortSwapV3ShieldedPositionManager
    let mut init_v3pm = CHAIN_ID.to_le_bytes().to_vec();
    init_v3pm.extend_from_slice(&d.genesis);
    let (_v3_pm_addr, rec) = d.deploy_contract(
        "FortSwapV3ShieldedPositionManager",
        "contracts/v3/FortSwapV3ShieldedPositionManager.for",
        Some(init_v3pm),
    );
    contracts.insert("FortSwapV3ShieldedPositionManager".into(), rec);

    // 11. FortSwapV4PoolManager (Singleton + flash accounting + ERC-6909 + 10-point IHooks)
    let mut init_v4pm = Vec::new();
    init_v4pm.extend_from_slice(vault_addr.as_bytes());
    init_v4pm.extend_from_slice(math_addr.as_bytes());
    let (v4_pm_addr, rec) = d.deploy_contract(
        "FortSwapV4PoolManager",
        "contracts/v4/FortSwapV4PoolManager.for",
        Some(init_v4pm),
    );
    contracts.insert("FortSwapV4PoolManager".into(), rec);

    // 12. ShieldedDynamicFeeHook
    let mut init_hook = Vec::new();
    init_hook.extend_from_slice(v4_pm_addr.as_bytes());
    init_hook.extend_from_slice(&500u32.to_le_bytes());  // baseFee = 500 pips (0.05%)
    init_hook.extend_from_slice(&100u32.to_le_bytes());  // +100 pips (0.01%) per swap
    init_hook.extend_from_slice(&5000u32.to_le_bytes()); // maxFee = 5000 pips (0.50%)
    let (hook_addr, rec) = d.deploy_contract(
        "ShieldedDynamicFeeHook",
        "contracts/v4/hooks/ShieldedDynamicFeeHook.for",
        Some(init_hook),
    );
    contracts.insert("ShieldedDynamicFeeHook".into(), rec);

    // 13. FortSwapV4Router
    let mut init_router = Vec::new();
    init_router.extend_from_slice(v4_pm_addr.as_bytes());
    init_router.extend_from_slice(vault_addr.as_bytes());
    init_router.extend_from_slice(&CHAIN_ID.to_le_bytes());
    init_router.extend_from_slice(&d.genesis);
    let (_v4_router_addr, rec) = d.deploy_contract(
        "FortSwapV4Router",
        "contracts/v4/FortSwapV4Router.for",
        Some(init_router),
    );
    contracts.insert("FortSwapV4Router".into(), rec);

    // 14. Reference ShieldedFRC34Token ("FortSwap Shielded USD", symbol "sUSD", canonical FRC-34 + IFRC34Escrow)
    // Security (`Grok SWAP-005`): derive minter commitment from operator's secret seed (or explicit env var),
    // NEVER from a hardcoded public string!
    let minter_comm: [u8; 32] = match std::env::var("FORT_SUSD_MINTER_COMM_HEX") {
        Ok(val) if !val.trim().is_empty() => hex::decode(val.trim().trim_start_matches("0x"))
            .expect("valid FORT_SUSD_MINTER_COMM_HEX")
            .try_into()
            .expect("32-byte minter commitment"),
        _ => {
            let mut minter_preimage = Vec::with_capacity(64);
            minter_preimage.extend_from_slice(&seed32);
            minter_preimage.extend_from_slice(b":fortswap-ri:susd-minter:v2");
            let minter_sk = bytes32_to_koala_hashed(&sha3_256(&minter_preimage));
            koala_digest_to_bytes32(&p2_sponge(DOM_SPEND_PK, &[minter_sk]))
        }
    };
    let mut init_susd = Vec::new();
    push_fip4_bytes(&mut init_susd, b"FortSwap Shielded USD");
    push_fip4_bytes(&mut init_susd, b"sUSD");
    init_susd.push(6u8);
    push_fip4_bytes(&mut init_susd, b"https://fortitude.grexie.com/logo.png");
    init_susd.extend_from_slice(&minter_comm);
    init_susd.extend_from_slice(&1_000_000_000_000_000u128.to_le_bytes());
    init_susd.extend_from_slice(&CHAIN_ID.to_le_bytes());
    init_susd.extend_from_slice(&genesis);
    let (susd_addr, rec) = d.deploy_contract(
        "ShieldedFRC34Token_sUSD",
        "contracts/tokens/ShieldedFRC34Token.for",
        Some(init_susd),
    );
    contracts.insert("ShieldedFRC34Token_sUSD".into(), rec);

    // 15. Reference TestShieldedFRC34Token ("FortSwap Test Shielded Gold", symbol "sGOLD", testnet-only faucet)
    let sgold_minter_comm: [u8; 32] = match std::env::var("FORT_SGOLD_MINTER_COMM_HEX") {
        Ok(val) if !val.trim().is_empty() => hex::decode(val.trim().trim_start_matches("0x"))
            .expect("valid FORT_SGOLD_MINTER_COMM_HEX")
            .try_into()
            .expect("32-byte minter commitment"),
        _ => {
            let mut minter_preimage = Vec::with_capacity(64);
            minter_preimage.extend_from_slice(&seed32);
            minter_preimage.extend_from_slice(b":fortswap-ri:sgold-minter:v2");
            let minter_sk = bytes32_to_koala_hashed(&sha3_256(&minter_preimage));
            koala_digest_to_bytes32(&p2_sponge(DOM_SPEND_PK, &[minter_sk]))
        }
    };
    let mut init_sgold = Vec::new();
    push_fip4_bytes(&mut init_sgold, b"FortSwap Test Shielded Gold");
    push_fip4_bytes(&mut init_sgold, b"sGOLD");
    init_sgold.push(6u8);
    push_fip4_bytes(&mut init_sgold, b"https://fortitude.grexie.com/logo.png");
    init_sgold.extend_from_slice(&sgold_minter_comm);
    init_sgold.extend_from_slice(&1_000_000_000_000_000u128.to_le_bytes());
    init_sgold.extend_from_slice(&100_000_000u128.to_le_bytes()); // 100 sGOLD fixed faucet amount
    init_sgold.extend_from_slice(&CHAIN_ID.to_le_bytes());
    init_sgold.extend_from_slice(&genesis);
    let (sgold_addr, rec) = d.deploy_contract(
        "TestShieldedFRC34Token_sGOLD",
        "contracts/tokens/TestShieldedFRC34Token.for",
        Some(init_sgold),
    );
    contracts.insert("TestShieldedFRC34Token_sGOLD".into(), rec);
    assert_eq!(contracts.len(), 15, "must deploy all 15 FortSwap RI contracts");

    // Verify canonical FRC-34 + IFRC34Escrow + FRC-20 FRC-165 interface support
    let mut si_frc34 = fip4_selector("supportsInterface(bytes4)").to_vec();
    si_frc34.extend_from_slice(&[0x8a, 0xca, 0x7b, 0x37]);
    assert_eq!(
        d.static_call(susd_addr, &si_frc34),
        vec![1u8],
        "sUSD must support FRC-34 (0x8aca7b37)"
    );
    assert_eq!(
        d.static_call(sgold_addr, &si_frc34),
        vec![1u8],
        "sGOLD must support FRC-34 (0x8aca7b37)"
    );
    let mut si_frc20 = fip4_selector("supportsInterface(bytes4)").to_vec();
    si_frc20.extend_from_slice(&[0x4b, 0x0d, 0x70, 0x34]);
    assert_eq!(
        d.static_call(wfort_addr, &si_frc20),
        vec![1u8],
        "WFORT must support tag40 FRC-20 (0x4b0d7034)"
    );
    assert_eq!(
        d.static_call(pusd_addr, &si_frc20),
        vec![1u8],
        "pUSD must support tag40 FRC-20 (0x4b0d7034)"
    );
    let mut si_push = fip4_selector("supportsInterface(bytes4)").to_vec();
    si_push.extend_from_slice(&[0x5c, 0x76, 0x62, 0x78]);
    assert_eq!(
        d.static_call(wfort_addr, &si_push),
        vec![1u8],
        "WFORT must support IFRC20Push (0x5c766278)"
    );
    assert_eq!(
        d.static_call(pusd_addr, &si_push),
        vec![1u8],
        "pUSD must support IFRC20Push (0x5c766278)"
    );
    let mut si_permit = fip4_selector("supportsInterface(bytes4)").to_vec();
    si_permit.extend_from_slice(&[0x3d, 0x59, 0x37, 0xa6]);
    assert_eq!(
        d.static_call(wfort_addr, &si_permit),
        vec![1u8],
        "WFORT must support IFRC2634ScopedPermit (0x3d5937a6)"
    );
    assert_eq!(
        d.static_call(pusd_addr, &si_permit),
        vec![1u8],
        "pUSD must support IFRC2634ScopedPermit (0x3d5937a6)"
    );
    let mut si_recv = fip4_selector("supportsInterface(bytes4)").to_vec();
    si_recv.extend_from_slice(&[0xad, 0x53, 0x7f, 0xe0]);
    assert_eq!(
        d.static_call(vault_addr, &si_recv),
        vec![1u8],
        "ShieldedAssetVault must support IFRC20Receiver (0xad537fe0)"
    );

    // Auto-detect token standard on ShieldedAssetVault for tFRC20/WFORT/pUSD (1), sUSD/sGOLD (2), and sPRV (3)
    let tfrc20_str = std::env::var("FORT_TFRC20_ADDR")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| LIVE_TFRC20_ADDR.to_string());
    let sprv_str = std::env::var("FORT_SPRV_ADDR")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| LIVE_SPRV_ADDR.to_string());
    let tfrc20_addr = Address::from_bech32m(tfrc20_str.trim()).expect("valid tFRC20");
    let sprv_addr = Address::from_bech32m(sprv_str.trim()).expect("valid sPRV");
    for (label, addr, expected) in [
        ("tFRC20", tfrc20_addr, 1u8),
        ("WFORT", wfort_addr, 1u8),
        ("pUSD", pusd_addr, 1u8),
        ("sUSD", susd_addr, 2u8),
        ("sGOLD", sgold_addr, 2u8),
        ("sPRV", sprv_addr, 3u8),
    ] {
        let mut det = fip4_selector("assetKind(address)").to_vec();
        det.extend_from_slice(addr.as_bytes());
        let got = d.static_call(vault_addr, &det);
        assert_eq!(got, vec![expected], "Vault assetKind({label}) expected {expected}, got {got:?}");
    }
    println!("VERIFIED_VAULT_AUTODETECT tFRC20/WFORT/pUSD=1(FRC-20) sUSD/sGOLD=2(FRC-34+Escrow) sPRV=3(FRC-34-Legacy)");

    // 12. Create live V2 Pair (tFRC20 / sUSD) via FORTCLN1 clone in FortSwapV2Factory
    let (c0, c1) = sort_currencies(tfrc20_addr, susd_addr);
    let mut pl_v2 = fip4_selector("createPair(address,address)").to_vec();
    pl_v2.extend_from_slice(tfrc20_addr.as_bytes());
    pl_v2.extend_from_slice(susd_addr.as_bytes());
    let v2_rcpt = d.call_contract(v2_factory_addr, pl_v2, 8_000_000);
    let v2_tx = fmt_tx_hash(&v2_rcpt["tx_hash"]);
    let mut pl_get_v2 = fip4_selector("getPair(address,address)").to_vec();
    pl_get_v2.extend_from_slice(c0.as_bytes());
    pl_get_v2.extend_from_slice(c1.as_bytes());
    let mut v2_pair_addr = v2_rcpt["output"]
        .as_str()
        .and_then(|s| hex::decode(s.trim_start_matches("0x")).ok())
        .filter(|b| b.len() >= 32)
        .map(|b| Address(b[..32].try_into().unwrap()))
        .unwrap_or(Address([0u8; 32]));
    if v2_pair_addr == Address([0u8; 32]) {
        for _ in 0..8 {
            let v2_pair_bytes = d.static_call(v2_factory_addr, &pl_get_v2);
            let candidate = Address(v2_pair_bytes[..32].try_into().unwrap());
            if candidate != Address([0u8; 32]) {
                v2_pair_addr = candidate;
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(500));
        }
    }
    println!(
        "CREATED_V2_PAIR (tFRC20/sUSD) addr={} tx={v2_tx}",
        v2_pair_addr.to_bech32m()
    );

    // 13. Create & initialize live V3 Pool (tFRC20 / sUSD, 30 bps / fee=3000) via FORTCLN1 clone
    let mut pl_v3 = fip4_selector("createPool(address,address,u32)").to_vec();
    pl_v3.extend_from_slice(tfrc20_addr.as_bytes());
    pl_v3.extend_from_slice(susd_addr.as_bytes());
    pl_v3.extend_from_slice(&3000u32.to_le_bytes());
    let v3_rcpt = d.call_contract(v3_factory_addr, pl_v3, 8_000_000);
    let v3_tx = fmt_tx_hash(&v3_rcpt["tx_hash"]);
    let mut pl_get_v3 = fip4_selector("getPool(address,address,u32)").to_vec();
    pl_get_v3.extend_from_slice(c0.as_bytes());
    pl_get_v3.extend_from_slice(c1.as_bytes());
    pl_get_v3.extend_from_slice(&3000u32.to_le_bytes());
    let mut v3_pool_addr = v3_rcpt["output"]
        .as_str()
        .and_then(|s| hex::decode(s.trim_start_matches("0x")).ok())
        .filter(|b| b.len() >= 32)
        .map(|b| Address(b[..32].try_into().unwrap()))
        .unwrap_or(Address([0u8; 32]));
    if v3_pool_addr == Address([0u8; 32]) {
        for _ in 0..8 {
            let v3_pool_bytes = d.static_call(v3_factory_addr, &pl_get_v3);
            let candidate = Address(v3_pool_bytes[..32].try_into().unwrap());
            if candidate != Address([0u8; 32]) {
                v3_pool_addr = candidate;
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(500));
        }
    }

    let mut pl_v3_init = fip4_selector("initialize(uint256)").to_vec();
    pl_v3_init.extend_from_slice(&u256_le(1u128 << 96)); // 1:1 initial sqrtPriceX96
    let v3_init_rcpt = d.call_contract(v3_pool_addr, pl_v3_init, 5_000_000);
    let v3_init_tx = fmt_tx_hash(&v3_init_rcpt["tx_hash"]);
    println!(
        "CREATED_V3_POOL (tFRC20/sUSD, 3000) addr={} create_tx={v3_tx} init_tx={v3_init_tx}",
        v3_pool_addr.to_bech32m()
    );

    // 14. Initialize live V4 Singleton Pool (tFRC20 / sUSD, DYNAMIC_FEE_FLAG=0x800000, ShieldedDynamicFeeHook)
    let mut pl_v4_init =
        fip4_selector("initialize(address,address,u32,i32,address,uint256)").to_vec();
    pl_v4_init.extend_from_slice(c0.as_bytes());
    pl_v4_init.extend_from_slice(c1.as_bytes());
    pl_v4_init.extend_from_slice(&0x800000u32.to_le_bytes());
    pl_v4_init.extend_from_slice(&60i32.to_le_bytes());
    pl_v4_init.extend_from_slice(hook_addr.as_bytes());
    pl_v4_init.extend_from_slice(&u256_le(1u128 << 96));
    let v4_init_rcpt = d.call_contract(v4_pm_addr, pl_v4_init, 6_000_000);
    let v4_init_tx = fmt_tx_hash(&v4_init_rcpt["tx_hash"]);

    let mut pl_pid = fip4_selector("computePoolId(address,address,u32,i32,address)").to_vec();
    pl_pid.extend_from_slice(c0.as_bytes());
    pl_pid.extend_from_slice(c1.as_bytes());
    pl_pid.extend_from_slice(&0x800000u32.to_le_bytes());
    pl_pid.extend_from_slice(&60i32.to_le_bytes());
    pl_pid.extend_from_slice(hook_addr.as_bytes());
    let v4_pool_id = d.static_call(v4_pm_addr, &pl_pid);
    let v4_pool_id_hex = format!("0x{}", hex::encode(&v4_pool_id[..32]));

    let mut pl_reg = fip4_selector("poolRegistered(bytes32)").to_vec();
    pl_reg.extend_from_slice(&v4_pool_id[..32]);
    assert_eq!(
        d.static_call(hook_addr, &pl_reg),
        vec![1u8],
        "ShieldedDynamicFeeHook afterInitialize did not register V4 pool"
    );
    println!("INITIALIZED_V4_POOL (tFRC20/sUSD, dynamic hook) pool_id={v4_pool_id_hex} tx={v4_init_tx}");

    let manifest = json!({
        "release_version": "0.9.5",
        "contract_count": contracts.len(),
        "network": "Fortitude Maranaia Testnet",
        "chain_id": CHAIN_ID,
        "genesis_hash": format!("0x{}", hex::encode(genesis)),
        "rpc_url": rpc,
        "explorer": FORTSCAN_BASE,
        "salt_tag": salt_tag,
        "reference_tokens": {
            "WFORT_wrapped_native": {
                "address": wfort_addr.to_bech32m(),
                "standard": "IWFORT + FRC-20 + IFRC20Push + FRC-2634",
                "vault_detected_type": 1,
                "fortscan": format!("{FORTSCAN_BASE}/address/{}", wfort_addr.to_bech32m())
            },
            "pUSD_scoped_permit_frc20": {
                "address": pusd_addr.to_bech32m(),
                "standard": "FRC-20 + IFRC20Push + FRC-2634",
                "vault_detected_type": 1,
                "fortscan": format!("{FORTSCAN_BASE}/address/{}", pusd_addr.to_bech32m())
            },
            "tFRC20_live_frc20": {
                "address": tfrc20_addr.to_bech32m(),
                "standard": "FRC-20",
                "vault_detected_type": 1,
                "fortscan": format!("{FORTSCAN_BASE}/address/{}", tfrc20_addr.to_bech32m())
            },
            "sPRV_live_frc34_legacy": {
                "address": sprv_addr.to_bech32m(),
                "standard": "FRC-34 (legacy, rejected on Vault custody)",
                "vault_detected_type": 3,
                "fortscan": format!("{FORTSCAN_BASE}/address/{}", sprv_addr.to_bech32m())
            },
            "sUSD_frc34_escrow": {
                "address": susd_addr.to_bech32m(),
                "standard": "FRC-34 + IFRC34Escrow",
                "vault_detected_type": 2,
                "fortscan": format!("{FORTSCAN_BASE}/address/{}", susd_addr.to_bech32m())
            },
            "sGOLD_test_frc34_faucet": {
                "address": sgold_addr.to_bech32m(),
                "standard": "FRC-34 + IFRC34Escrow (testnet faucet)",
                "vault_detected_type": 2,
                "fortscan": format!("{FORTSCAN_BASE}/address/{}", sgold_addr.to_bech32m())
            }
        },
        "contracts": contracts,
        "live_pools": {
            "v2_tFRC20_sUSD": {
                "currency0": c0.to_bech32m(),
                "currency1": c1.to_bech32m(),
                "pair_address": v2_pair_addr.to_bech32m(),
                "create_tx": v2_tx,
                "fortscan_contract": format!("{FORTSCAN_BASE}/address/{}", v2_pair_addr.to_bech32m()),
                "fortscan_tx": format!("{FORTSCAN_BASE}/tx/{v2_tx}")
            },
            "v3_tFRC20_sUSD_3000": {
                "currency0": c0.to_bech32m(),
                "currency1": c1.to_bech32m(),
                "fee": 3000,
                "tick_spacing": 60,
                "pool_address": v3_pool_addr.to_bech32m(),
                "create_tx": v3_tx,
                "init_tx": v3_init_tx,
                "fortscan_contract": format!("{FORTSCAN_BASE}/address/{}", v3_pool_addr.to_bech32m()),
                "fortscan_tx": format!("{FORTSCAN_BASE}/tx/{v3_tx}")
            },
            "v4_tFRC20_sUSD_dynamic_hook": {
                "currency0": c0.to_bech32m(),
                "currency1": c1.to_bech32m(),
                "fee": "0x800000 (DYNAMIC_FEE_FLAG)",
                "tick_spacing": 60,
                "hooks": hook_addr.to_bech32m(),
                "pool_manager": v4_pm_addr.to_bech32m(),
                "pool_id": v4_pool_id_hex,
                "init_tx": v4_init_tx,
                "fortscan_tx": format!("{FORTSCAN_BASE}/tx/{v4_init_tx}")
            }
        }
    });

    let dep_dir = repo_root().join("deployments");
    std::fs::create_dir_all(&dep_dir).unwrap();
    let out_path = dep_dir.join("maranaia-4314.json");
    std::fs::write(&out_path, serde_json::to_string_pretty(&manifest).unwrap() + "\n").unwrap();
    println!("WROTE {}", out_path.display());
}
