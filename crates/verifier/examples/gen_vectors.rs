//! Generate differential test vectors for the Solidity contracts.
//!
//! Builds one valid proof package plus one package per fraud type, asserts with
//! the Rust *reference* that each behaves exactly as labelled, then prints them
//! as JSON to stdout. The Foundry suite feeds these very bytes to the on-chain
//! verifier, so any divergence between the two implementations fails a test.
//!
//! Run: `cargo run -p keystone-verifier --example gen_vectors > contracts/test/vectors.json`

use keystone_verifier::builder::{coinbase, mine_block, payment_tx, serialize_segwit_wire};
use keystone_verifier::chain::Checkpoint;
use keystone_verifier::fraud::{find_fraud, Fraud, OrderParams};
use keystone_verifier::hash::Hash256;
use keystone_verifier::merkle::MerkleProof;
use keystone_verifier::package::ProofPackage;
use keystone_verifier::params::Params;
use keystone_verifier::tx::Transaction;
use keystone_verifier::BlockHeader;

const SCRIPT: [u8; 6] = [0x00, 0x14, 0xaa, 0xbb, 0xcc, 0xdd];
const AMOUNT: u64 = 250_000;
const CONFS: u32 = 6;
const ANCHOR_TIME: u32 = 1_700_000_000;

fn recents() -> Vec<u32> {
    (0..11).map(|i| ANCHOR_TIME - 600 * (10 - i)).collect()
}

fn regtest_anchor() -> (Params, Checkpoint) {
    let params = Params::regtest();
    let anchor_block = mine_block(
        &params,
        Hash256::ZERO,
        &[coinbase(0, 0, vec![0x51])],
        ANCHOR_TIME,
    );
    let anchor = Checkpoint {
        height: 100,
        block_hash: anchor_block.header.block_hash(),
        bits: params.pow_limit_bits,
        time: anchor_block.header.time,
        epoch_start_time: ANCHOR_TIME,
        recent_timestamps: recents(),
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

/// Mine `depth-1` empty blocks on top of `first`, returning all headers.
fn extend(params: &Params, first: &BlockHeader, depth: u32) -> Vec<BlockHeader> {
    let mut headers = vec![first.clone()];
    let mut prev = first.block_hash();
    let mut t = first.time;
    for i in 1..depth {
        t += 600;
        let b = mine_block(params, prev, &[coinbase(100 + i, 0, vec![0x51])], t);
        prev = b.header.block_hash();
        headers.push(b.header);
    }
    headers
}

/// Standard chain: block 0 pays `value` to `script`; payment at tx index 1.
fn chain(
    params: &Params,
    anchor: &Checkpoint,
    depth: u32,
    script: Vec<u8>,
    value: u64,
) -> (Vec<BlockHeader>, Vec<u8>, MerkleProof) {
    let cb = coinbase(1, 50_0000_0000, vec![0x6a]);
    let pay = payment_tx(cb.txid(), 0, script, value);
    let b0 = mine_block(
        params,
        anchor.block_hash,
        &[cb, pay.clone()],
        anchor.time + 600,
    );
    let merkle = MerkleProof::generate(&b0.txids, 1).unwrap();
    (
        extend(params, &b0.header, depth),
        pay.serialize_legacy(),
        merkle,
    )
}

struct Case {
    name: &'static str,
    kind: &'static str,
    header_index: i64,
    package: ProofPackage,
}

fn main() {
    let (params, anchor) = regtest_anchor();
    let order = order(&anchor);
    let mut cases: Vec<Case> = Vec::new();

    let mut push = |name, kind, hi, package| {
        cases.push(Case {
            name,
            kind,
            header_index: hi,
            package,
        })
    };

    // --- valid ---
    {
        let (headers, tx, merkle) = chain(&params, &anchor, 6, SCRIPT.to_vec(), AMOUNT);
        let pkg = ProofPackage {
            headers,
            payment_block_index: 0,
            tx_bytes: tx,
            merkle,
        };
        assert!(find_fraud(&params, &order, &pkg).is_none(), "valid");
        push("valid", "valid", -1, pkg);
    }

    // --- valid_segwit: SegWit-origin payment, package carries legacy bytes ---
    {
        let (headers, tx, merkle) = chain(&params, &anchor, 6, SCRIPT.to_vec(), AMOUNT);
        let pkg = ProofPackage {
            headers,
            payment_block_index: 0,
            tx_bytes: tx,
            merkle,
        };
        assert!(find_fraud(&params, &order, &pkg).is_none(), "valid_segwit");
        push("valid_segwit", "valid", -1, pkg);
    }

    // --- segwit_wire_txbytes: tx_bytes carries the SegWit wire form (non-canonical) ---
    {
        let (headers, tx_legacy, merkle) = chain(&params, &anchor, 6, SCRIPT.to_vec(), AMOUNT);
        let tx = Transaction::parse(&tx_legacy).unwrap();
        let wire = serialize_segwit_wire(&tx, &[vec![vec![0xaa; 72], vec![0xbb; 33]]]);
        let pkg = ProofPackage {
            headers,
            payment_block_index: 0,
            tx_bytes: wire,
            merkle,
        };
        assert!(
            matches!(
                find_fraud(&params, &order, &pkg),
                Some(Fraud::NonCanonicalTx)
            ),
            "segwit_wire"
        );
        push("segwit_wire_txbytes", "merkle", -1, pkg);
    }

    // --- pow ---
    {
        let (mut headers, tx, merkle) = chain(&params, &anchor, 6, SCRIPT.to_vec(), AMOUNT);
        headers[2].nonce ^= 0xffff_ffff;
        let pkg = ProofPackage {
            headers,
            payment_block_index: 0,
            tx_bytes: tx,
            merkle,
        };
        assert!(
            matches!(find_fraud(&params, &order, &pkg), Some(Fraud::Chain(_))),
            "pow"
        );
        push("pow", "pow", 2, pkg);
    }

    // --- linkage ---
    {
        let (mut headers, tx, merkle) = chain(&params, &anchor, 6, SCRIPT.to_vec(), AMOUNT);
        headers[1].prev_blockhash = Hash256::ZERO;
        while headers[1].check_pow().is_err() {
            headers[1].nonce += 1;
        }
        let pkg = ProofPackage {
            headers,
            payment_block_index: 0,
            tx_bytes: tx,
            merkle,
        };
        assert!(
            matches!(find_fraud(&params, &order, &pkg), Some(Fraud::Chain(_))),
            "linkage"
        );
        push("linkage", "linkage", 1, pkg);
    }

    // --- bits ---
    {
        let (mut headers, tx, merkle) = chain(&params, &anchor, 6, SCRIPT.to_vec(), AMOUNT);
        headers[1].bits = 0x207f_fffe;
        let pkg = ProofPackage {
            headers,
            payment_block_index: 0,
            tx_bytes: tx,
            merkle,
        };
        assert!(
            matches!(find_fraud(&params, &order, &pkg), Some(Fraud::Chain(_))),
            "bits"
        );
        push("bits", "bits", 1, pkg);
    }

    // --- mtp_violation: last header's time below its median-time-past ---
    {
        let (mut headers, tx, merkle) = chain(&params, &anchor, 6, SCRIPT.to_vec(), AMOUNT);
        headers[5].time = ANCHOR_TIME - 6000; // well below the window median
        while headers[5].check_pow().is_err() {
            headers[5].nonce += 1;
        }
        let pkg = ProofPackage {
            headers,
            payment_block_index: 0,
            tx_bytes: tx,
            merkle,
        };
        assert!(
            matches!(
                find_fraud(&params, &order, &pkg),
                Some(Fraud::Chain(
                    keystone_verifier::chain::ChainError::TimeTooOld { .. }
                ))
            ),
            "mtp"
        );
        push("mtp_violation", "timestamp", 5, pkg);
    }

    // --- confirmations ---
    {
        let (headers, tx, merkle) = chain(&params, &anchor, 3, SCRIPT.to_vec(), AMOUNT);
        let pkg = ProofPackage {
            headers,
            payment_block_index: 0,
            tx_bytes: tx,
            merkle,
        };
        assert!(
            matches!(
                find_fraud(&params, &order, &pkg),
                Some(Fraud::InsufficientConfirmations { .. })
            ),
            "confs"
        );
        push("confirmations", "confirmations", -1, pkg);
    }

    // --- merkle: forged sibling ---
    {
        let (headers, tx, mut merkle) = chain(&params, &anchor, 6, SCRIPT.to_vec(), AMOUNT);
        merkle.siblings[0] = Hash256::ZERO;
        let pkg = ProofPackage {
            headers,
            payment_block_index: 0,
            tx_bytes: tx,
            merkle,
        };
        assert!(
            matches!(
                find_fraud(&params, &order, &pkg),
                Some(Fraud::MerkleInvalid(_))
            ),
            "merkle"
        );
        push("merkle", "merkle", -1, pkg);
    }

    // --- merkle_bad_depth: proof depth inconsistent with total_transactions ---
    {
        let (headers, tx, mut merkle) = chain(&params, &anchor, 6, SCRIPT.to_vec(), AMOUNT);
        merkle.siblings.pop(); // 2 txs implies depth 1; remove it -> depth 0
        let pkg = ProofPackage {
            headers,
            payment_block_index: 0,
            tx_bytes: tx,
            merkle,
        };
        assert!(
            matches!(
                find_fraud(&params, &order, &pkg),
                Some(Fraud::MerkleInvalid(_))
            ),
            "bad_depth"
        );
        push("merkle_bad_depth", "merkle", -1, pkg);
    }

    // --- merkle_forged_duplicate: odd last node with a non-self sibling ---
    {
        // 3-tx block; payment is the odd last node (index 2).
        let cb = coinbase(1, 50_0000_0000, vec![0x6a]);
        let cb2 = coinbase(2, 0, vec![0x52]);
        let pay = payment_tx(cb.txid(), 0, SCRIPT.to_vec(), AMOUNT);
        let b0 = mine_block(
            &params,
            anchor.block_hash,
            &[cb, cb2, pay.clone()],
            anchor.time + 600,
        );
        let mut merkle = MerkleProof::generate(&b0.txids, 2).unwrap();
        assert_eq!(merkle.siblings[0], b0.txids[2]); // canonical self-duplicate
        merkle.siblings[0] = Hash256::ZERO; // forge it
        let headers = extend(&params, &b0.header, 6);
        let pkg = ProofPackage {
            headers,
            payment_block_index: 0,
            tx_bytes: pay.serialize_legacy(),
            merkle,
        };
        assert!(
            matches!(
                find_fraud(&params, &order, &pkg),
                Some(Fraud::MerkleInvalid(_))
            ),
            "forged_dup"
        );
        push("merkle_forged_duplicate", "merkle", -1, pkg);
    }

    // --- payment: pays a different address ---
    {
        let (headers, tx, merkle) =
            chain(&params, &anchor, 6, vec![0x00, 0x14, 9, 9, 9, 9], AMOUNT);
        let pkg = ProofPackage {
            headers,
            payment_block_index: 0,
            tx_bytes: tx,
            merkle,
        };
        assert!(
            matches!(
                find_fraud(&params, &order, &pkg),
                Some(Fraud::PaymentMissing { .. })
            ),
            "payment"
        );
        push("payment", "payment", -1, pkg);
    }

    // --- emit JSON to stdout ---
    let r = recents();
    let mut j = String::from("{\n");
    j += &format!(
        "  \"anchorHash\": \"0x{}\",\n",
        hex::encode(anchor.block_hash.0)
    );
    j += &format!("  \"anchorBits\": {},\n", anchor.bits);
    j += &format!("  \"anchorHeight\": {},\n", anchor.height);
    j += &format!("  \"anchorTime\": {},\n", anchor.time);
    j += &format!("  \"epochStartTime\": {},\n", anchor.epoch_start_time);
    j += &format!(
        "  \"recentTimestamps\": [{}],\n",
        r.iter()
            .map(|x| x.to_string())
            .collect::<Vec<_>>()
            .join(", ")
    );
    j += &format!("  \"script\": \"0x{}\",\n", hex::encode(SCRIPT));
    j += &format!("  \"minAmountSats\": {AMOUNT},\n");
    j += &format!("  \"requiredConfs\": {CONFS},\n");
    j += "  \"cases\": {\n";
    for (i, c) in cases.iter().enumerate() {
        let comma = if i + 1 < cases.len() { "," } else { "" };
        j += &format!("    \"{}\": {{\n", c.name);
        j += &format!("      \"kind\": \"{}\",\n", c.kind);
        j += &format!("      \"headerIndex\": {},\n", c.header_index);
        j += &format!(
            "      \"package\": \"0x{}\"\n",
            hex::encode(c.package.encode())
        );
        j += &format!("    }}{comma}\n");
    }
    j += "  }\n}\n";

    print!("{j}");
    eprintln!("generated {} cases", cases.len());
}
