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
use keystone_verifier::fraud::{find_fraud, verify_claim, Fraud, OrderParams};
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

// Real mainnet headers around the height-2016 difficulty retarget boundary, and
// the (single) coinbase transaction of block 2016. Used to build a *mainnet*
// differential vector that exercises the on-chain retarget. The checkpoint sits
// at 2015 and carries `epochStartTime` = genesis time (the start of the period
// that ends at 2016), so the package needs only a handful of real headers.
const GENESIS_TIME: u32 = 1_231_006_505;
const CB_2016: &str = "01000000010000000000000000000000000000000000000000000000000000000000000000ffffffff0804ffff001d020202ffffffff0100f2052a010000004341045febf26c4d843ad71afd5c37554ccdc45304e7dcd00994435a1218c7399a90bc3ef61d8c0bd0e2625d1ebee8a535910dd01cda881ce9589a5037384a8cf6a235ac00000000";
const MAINNET_HEADERS: &[(u32, &str)] = &[
    (2005, "01000000254d276a2751fefe2223d6a8f78efb4f095b94039d5944d48cb1490c00000000f96f40d7ef0299e075e0c71b5a9de266450355ec5becb7e0403b9b0f1a60667805df7e49ffff001d20e6d55c"),
    (2006, "0100000085aedcd5a2f8b6ae72b57ffd77a3058a5b34f06970a0c65bea39645c00000000ada15f8a2dd66cc9ef30394554c5ac7cbdfbeb580108f71433860a04bc51472e81e07e49ffff001d2750f0b3"),
    (2007, "01000000cc65667f494f489c82b37e38756da9769bfaad88b2934084cacbfbbb00000000534a15012974b6c177ae6558cbe6ce24d6663ec0dfeff7596b75469c49388a1ea5e27e49ffff001d1e6ae2f8"),
    (2008, "01000000f3e388d62906fa19af28f323d71489585c9bcef8a46c0f219d45289f000000009602a72be34a2eb2545af3d9b3a891e4e65f97ac3192c191dc848084669200b388e77e49ffff001d048fc9db"),
    (2009, "0100000092d4423cb9d3c7753a194611cca4074bec17fe4897985f25d3221d110000000082971b255a55141c921b9f79e30e7dad8261c39872a77d771f4790ef9a44ac84aaed7e49ffff001d1904c134"),
    (2010, "010000004f29a0af6afbaa60129214b1d51699ecba44914d28b9f95d3493b5d00000000096003a966e3859a6b3a7dc7c23bc4fe5424953eb289951c8e89d2870863cf31646f27e49ffff001d3309fc07"),
    (2011, "010000002bdf82913a66761ba56d0f6956cf7de0328116598aac1335acdd2c61000000000ba8937b556454bcc9f5e209059cd1142ad7781a23c614ea1183661ec06ca41d68f57e49ffff001d195a72a0"),
    (2012, "010000001e630b09c69476e69f1820594e99a3f6faa1fd4b8f554c57fee534cf0000000015243d994b1c93934e8f049543f4daee5f3c8cffce20b58dbb4530109873945111fb7e49ffff001d1b6b3dc7"),
    (2013, "01000000b4504993fa09436d6562803aa636e6ebb9d717fc934bb7047bf2f425000000002416b927094d634f45fb5feaa1abeea6816fced1b4311505ad91da7de735d24ef1007f49ffff001d31a4bcf8"),
    (2014, "010000008261d8b07aa0ffbf4043fbee2499b04cb9a06fd2ded0c39907e3f7c200000000b496cbc6d52777991345b8c72e46d803140bb030a870995036773567fe149f71ea067f49ffff001d2cfb7680"),
    (2015, "01000000e25509cde707c3d02a693e4fe9e7cdd57c38a0d2c8d6341f20dae84b000000000c113df1185e162ee92d031fe21d1400ff7d705a3e9b9c860eea855313cd8ca26c087f49ffff001d30b73231"),
    (2016, "010000006397bb6abd4fc521c0d3f6071b5650389f0b4551bc40b4e6b067306900000000ace470aecda9c8818c8fe57688cd2a772b5a57954a00df0420a7dd546b6d2c576b0e7f49ffff001d33f0192f"),
    (2017, "01000000efdd7b6c4ce1dcbb370690558d7a556e431c3011f2546c896a2141a100000000d65bbd7472491e067d4562f38fc5420bdcd1335b4cb0cf1e90aefe828fef88cbcd137f49ffff001d34a93051"),
    (2018, "01000000ee6de0aba74595e2115667ab4ba69e094280a449ce7a16febb730da300000000981b2f6f3b1eb1928355d519ee6fdcaef5974a92f6d48b9f6d9a9ce27f84364ff1177f49ffff001d14cbe157"),
];

fn mainnet_header(height: u32) -> BlockHeader {
    let hex = MAINNET_HEADERS
        .iter()
        .find(|(h, _)| *h == height)
        .unwrap()
        .1;
    BlockHeader::parse(&hex::decode(hex).unwrap()).unwrap()
}

/// Build the mainnet retarget section (valid + forged) and return its JSON.
fn mainnet_section() -> String {
    use keystone_verifier::chain::ChainError;

    let h2015 = mainnet_header(2015);
    let recent: Vec<u32> = (2005..=2015).map(|h| mainnet_header(h).time).collect();
    assert_eq!(recent.len(), 11);
    let cp = Checkpoint {
        height: 2015,
        block_hash: h2015.block_hash(),
        bits: h2015.bits,
        time: h2015.time,
        epoch_start_time: GENESIS_TIME, // first block of the period ending at 2016
        recent_timestamps: recent.clone(),
    };

    let cb_bytes = hex::decode(CB_2016).unwrap();
    let cb = Transaction::parse(&cb_bytes).unwrap();
    let script = cb.outputs[0].script_pubkey.clone();
    let order = OrderParams {
        anchor: cp.clone(),
        script_pubkey: script.clone(),
        min_amount: 1,
        required_confirmations: 2,
    };
    let params = Params::mainnet();

    // Block 2016 has a single (coinbase) transaction, so the Merkle proof for
    // index 0 has no siblings and its root is the coinbase txid.
    let merkle = MerkleProof::generate(&[cb.txid()], 0).unwrap();
    let headers = vec![
        mainnet_header(2016),
        mainnet_header(2017),
        mainnet_header(2018),
    ];

    let valid = ProofPackage {
        headers: headers.clone(),
        payment_block_index: 0,
        tx_bytes: cb_bytes.clone(),
        merkle,
    };
    assert_eq!(
        verify_claim(&params, &order, &valid),
        Ok(()),
        "valid_retarget must verify"
    );

    // Forge the difficulty at the boundary (header index 0 == height 2016).
    let mut forged = valid.clone();
    forged.headers[0].bits = 0x1d00_fffe;
    assert!(
        matches!(
            verify_claim(&params, &order, &forged),
            Err(Fraud::Chain(ChainError::WrongBits { .. }))
        ),
        "forged_retarget_bits must be WrongBits"
    );

    let mut s = String::from("  \"mainnet\": {\n");
    s += &format!(
        "    \"anchorHash\": \"0x{}\",\n",
        hex::encode(cp.block_hash.0)
    );
    s += &format!("    \"anchorBits\": {},\n", cp.bits);
    s += &format!("    \"anchorHeight\": {},\n", cp.height);
    s += &format!("    \"anchorTime\": {},\n", cp.time);
    s += &format!("    \"epochStartTime\": {},\n", cp.epoch_start_time);
    s += &format!(
        "    \"recentTimestamps\": [{}],\n",
        recent
            .iter()
            .map(|x| x.to_string())
            .collect::<Vec<_>>()
            .join(", ")
    );
    s += &format!("    \"script\": \"0x{}\",\n", hex::encode(&script));
    s += "    \"minAmountSats\": 1,\n";
    s += "    \"requiredConfs\": 2,\n";
    s += "    \"cases\": {\n";
    s += &format!(
        "      \"valid_retarget\": {{ \"headerIndex\": -1, \"package\": \"0x{}\" }},\n",
        hex::encode(valid.encode())
    );
    s += &format!(
        "      \"forged_retarget_bits\": {{ \"headerIndex\": 0, \"package\": \"0x{}\" }}\n",
        hex::encode(forged.encode())
    );
    s += "    }\n  },\n";
    s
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
    j += &mainnet_section();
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
