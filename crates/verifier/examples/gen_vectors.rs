//! Generate differential test vectors for the Solidity contracts.
//!
//! Builds one valid proof package plus one package per fraud type, asserts with
//! the Rust *reference* that each behaves exactly as labelled, then writes them
//! to `contracts/test/vectors.json`. The Foundry suite feeds these very bytes
//! to the on-chain verifier, so any divergence between the two implementations
//! fails a test.
//!
//! Run: `cargo run -p keystone-verifier --example gen_vectors`

use keystone_verifier::builder::{coinbase, mine_block, payment_tx, Block};
use keystone_verifier::chain::Checkpoint;
use keystone_verifier::fraud::{find_fraud, Fraud, OrderParams};
use keystone_verifier::hash::Hash256;
use keystone_verifier::merkle::MerkleProof;
use keystone_verifier::package::ProofPackage;
use keystone_verifier::params::Params;

const SCRIPT: [u8; 6] = [0x00, 0x14, 0xaa, 0xbb, 0xcc, 0xdd];
const AMOUNT: u64 = 250_000;
const CONFS: u32 = 6;
const ANCHOR_TIME: u32 = 1_700_000_000;

fn regtest_anchor() -> (Params, Checkpoint) {
    let params = Params::regtest();
    let anchor_block = mine_block(&params, Hash256::ZERO, &[coinbase(0, 0, vec![0x51])], ANCHOR_TIME);
    let anchor = Checkpoint {
        height: 100,
        block_hash: anchor_block.header.block_hash(),
        bits: params.pow_limit_bits,
        time: anchor_block.header.time,
        epoch_start_time: anchor_block.header.time,
        recent_timestamps: vec![anchor_block.header.time],
    };
    (params, anchor)
}

fn order(anchor: &Checkpoint) -> OrderParams {
    OrderParams {
        anchor: anchor.clone(),
        script_pubkey: SCRIPT.to_vec(),
        min_amount: AMOUNT,
        required_confirmations: CONFS,
    }
}

/// Build a chain of `depth` blocks on `anchor`; block 0 contains a payment of
/// `value` to `script`. Returns (headers, payment_tx_legacy_bytes, merkle_proof).
fn build_chain(
    params: &Params,
    anchor: &Checkpoint,
    depth: u32,
    script: Vec<u8>,
    value: u64,
) -> (Vec<keystone_verifier::BlockHeader>, Vec<u8>, MerkleProof) {
    let cb = coinbase(1, 50_0000_0000, vec![0x6a]);
    let pay = payment_tx(cb.txid(), 0, script, value);
    let b0 = mine_block(params, anchor.block_hash, &[cb, pay.clone()], anchor.time + 600);
    let merkle = MerkleProof::generate(&b0.txids, 1).unwrap();

    let mut headers = vec![b0.header.clone()];
    let mut prev = b0.header.block_hash();
    let mut t = b0.header.time;
    let mut blocks: Vec<Block> = vec![b0];
    for i in 1..depth {
        t += 600;
        let b = mine_block(params, prev, &[coinbase(100 + i, 0, vec![0x51])], t);
        prev = b.header.block_hash();
        headers.push(b.header.clone());
        blocks.push(b);
    }
    (headers, pay.serialize_legacy(), merkle)
}

fn remine(h: &mut keystone_verifier::BlockHeader) {
    while h.check_pow().is_err() {
        h.nonce = h.nonce.wrapping_add(1);
    }
}

struct Case {
    name: &'static str,
    kind: &'static str,
    header_index: i64, // -1 if not applicable
    package: ProofPackage,
}

fn main() {
    let (params, anchor) = regtest_anchor();
    let order = order(&anchor);
    let mut cases: Vec<Case> = Vec::new();

    // --- valid ---
    {
        let (headers, tx, merkle) = build_chain(&params, &anchor, 6, SCRIPT.to_vec(), AMOUNT);
        let pkg = ProofPackage {headers, payment_block_index: 0, tx_bytes: tx, merkle};
        assert!(find_fraud(&params, &order, &pkg).is_none(), "valid must have no fraud");
        cases.push(Case {name: "valid", kind: "valid", header_index: -1, package: pkg});
    }

    // --- pow: tamper a header's nonce so it fails its own PoW ---
    {
        let (mut headers, tx, merkle) = build_chain(&params, &anchor, 6, SCRIPT.to_vec(), AMOUNT);
        headers[2].nonce ^= 0xffff_ffff;
        let pkg = ProofPackage {headers, payment_block_index: 0, tx_bytes: tx, merkle};
        assert!(matches!(find_fraud(&params, &order, &pkg), Some(Fraud::Chain(_))), "pow");
        cases.push(Case {name: "pow", kind: "pow", header_index: 2, package: pkg});
    }

    // --- linkage: break a prev-hash link (re-mine so PoW still passes) ---
    {
        let (mut headers, tx, merkle) = build_chain(&params, &anchor, 6, SCRIPT.to_vec(), AMOUNT);
        headers[1].prev_blockhash = Hash256::ZERO;
        remine(&mut headers[1]);
        let pkg = ProofPackage {headers, payment_block_index: 0, tx_bytes: tx, merkle};
        assert!(matches!(find_fraud(&params, &order, &pkg), Some(Fraud::Chain(_))), "linkage");
        cases.push(Case {name: "linkage", kind: "linkage", header_index: 1, package: pkg});
    }

    // --- bits: a header carries the wrong difficulty ---
    {
        let (mut headers, tx, merkle) = build_chain(&params, &anchor, 6, SCRIPT.to_vec(), AMOUNT);
        headers[1].bits = 0x207f_fffe; // != regtest pow_limit_bits
        let pkg = ProofPackage {headers, payment_block_index: 0, tx_bytes: tx, merkle};
        assert!(matches!(find_fraud(&params, &order, &pkg), Some(Fraud::Chain(_))), "bits");
        cases.push(Case {name: "bits", kind: "bits", header_index: 1, package: pkg});
    }

    // --- confirmations: chain too short ---
    {
        let (headers, tx, merkle) = build_chain(&params, &anchor, 3, SCRIPT.to_vec(), AMOUNT);
        let pkg = ProofPackage {headers, payment_block_index: 0, tx_bytes: tx, merkle};
        assert!(
            matches!(find_fraud(&params, &order, &pkg), Some(Fraud::InsufficientConfirmations { .. })),
            "confirmations"
        );
        cases.push(Case {name: "confirmations", kind: "confirmations", header_index: -1, package: pkg});
    }

    // --- merkle: a forged sibling ---
    {
        let (headers, tx, mut merkle) = build_chain(&params, &anchor, 6, SCRIPT.to_vec(), AMOUNT);
        merkle.siblings[0] = Hash256::ZERO;
        let pkg = ProofPackage {headers, payment_block_index: 0, tx_bytes: tx, merkle};
        assert!(matches!(find_fraud(&params, &order, &pkg), Some(Fraud::MerkleInvalid(_))), "merkle");
        cases.push(Case {name: "merkle", kind: "merkle", header_index: -1, package: pkg});
    }

    // --- payment: pays a different address ---
    {
        let wrong = vec![0x00, 0x14, 0x09, 0x09, 0x09, 0x09];
        let (headers, tx, merkle) = build_chain(&params, &anchor, 6, wrong, AMOUNT);
        let pkg = ProofPackage {headers, payment_block_index: 0, tx_bytes: tx, merkle};
        assert!(matches!(find_fraud(&params, &order, &pkg), Some(Fraud::PaymentMissing { .. })), "payment");
        cases.push(Case {name: "payment", kind: "payment", header_index: -1, package: pkg});
    }

    // Emit JSON (hand-rolled; no serde dependency).
    let mut json = String::from("{\n");
    json += &format!("  \"anchorHash\": \"0x{}\",\n", hex::encode(anchor.block_hash.0));
    json += &format!("  \"anchorBits\": {},\n", anchor.bits);
    json += &format!("  \"script\": \"0x{}\",\n", hex::encode(SCRIPT));
    json += &format!("  \"minAmountSats\": {AMOUNT},\n");
    json += &format!("  \"requiredConfs\": {CONFS},\n");
    json += "  \"cases\": {\n";
    for (i, c) in cases.iter().enumerate() {
        let comma = if i + 1 < cases.len() { "," } else { "" };
        json += &format!("    \"{}\": {{\n", c.name);
        json += &format!("      \"kind\": \"{}\",\n", c.kind);
        json += &format!("      \"headerIndex\": {},\n", c.header_index);
        json += &format!("      \"package\": \"0x{}\"\n", hex::encode(c.package.encode()));
        json += &format!("    }}{comma}\n");
    }
    json += "  }\n}\n";

    let path = "contracts/test/vectors.json";
    std::fs::write(path, &json).expect("write vectors.json");
    eprintln!("wrote {} ({} cases) to {path}", json.len(), cases.len());
}
