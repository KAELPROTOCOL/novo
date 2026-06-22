//! Integration tests against *real* Bitcoin mainnet data.
//!
//! Two independent forms of assurance:
//!   1. The from-scratch reference verifier validates a contiguous real chain
//!      that crosses the difficulty retarget boundary at height 2016.
//!   2. A differential check: for every fixture header, rust-bitcoin (an
//!      independent implementation) must agree on the block hash. A bug would
//!      have to exist in *both* codebases to slip through.

mod common;

use bitcoin::consensus::encode::deserialize;
use keystone_verifier::chain::{verify_headers, ChainError, Checkpoint};
use keystone_verifier::fraud::{verify_claim, Fraud, OrderParams};
use keystone_verifier::merkle::MerkleProof;
use keystone_verifier::package::ProofPackage;
use keystone_verifier::params::Params;
use keystone_verifier::tx::Transaction;
use keystone_verifier::{BlockHeader, Hash256};

/// Block 2016's single (coinbase) transaction — the payment for the mainnet
/// retarget vector.
const CB_2016: &str = "01000000010000000000000000000000000000000000000000000000000000000000000000ffffffff0804ffff001d020202ffffffff0100f2052a010000004341045febf26c4d843ad71afd5c37554ccdc45304e7dcd00994435a1218c7399a90bc3ef61d8c0bd0e2625d1ebee8a535910dd01cda881ce9589a5037384a8cf6a235ac00000000";

/// Parse every fixture header with our parser, indexed by height.
fn parsed() -> Vec<(u32, BlockHeader)> {
    common::HEADERS
        .iter()
        .map(|(h, _id, hex)| {
            let bytes = hex::decode(hex).unwrap();
            (*h, BlockHeader::parse(&bytes).unwrap())
        })
        .collect()
}

fn header_at(height: u32) -> BlockHeader {
    parsed()
        .into_iter()
        .find(|(h, _)| *h == height)
        .map(|(_, hdr)| hdr)
        .expect("fixture present")
}

#[test]
fn block_hashes_match_explorer_ids() {
    for (_h, id, hex) in common::HEADERS {
        let hdr = BlockHeader::parse(&hex::decode(hex).unwrap()).unwrap();
        assert_eq!(&hdr.block_hash().to_hex(), id, "block id mismatch");
    }
}

#[test]
fn differential_against_rust_bitcoin() {
    for (_h, _id, hex) in common::HEADERS {
        let bytes = hex::decode(hex).unwrap();
        let ours = BlockHeader::parse(&bytes).unwrap();

        let theirs: bitcoin::block::Header = deserialize(&bytes).unwrap();

        // Independent implementations must agree on the block hash...
        assert_eq!(
            ours.block_hash().to_hex(),
            theirs.block_hash().to_string(),
            "block hash disagreement with rust-bitcoin"
        );
        // ...and on the parsed scalar fields.
        assert_eq!(ours.version, theirs.version.to_consensus());
        assert_eq!(ours.bits, theirs.bits.to_consensus());
        assert_eq!(ours.nonce, theirs.nonce);
        assert_eq!(ours.time, theirs.time);
    }
}

#[test]
fn validates_real_chain_across_retarget_boundary() {
    let params = Params::mainnet();

    // Epoch containing height 2015 starts at genesis (block 0).
    let genesis_time = header_at(0).time;

    // Checkpoint at height 2015: carries the 11 timestamps for blocks 2005..=2015.
    let recent: Vec<u32> = (2005..=2015).map(|h| header_at(h).time).collect();
    assert_eq!(recent.len(), 11);
    let cp_header = header_at(2015);
    let checkpoint = Checkpoint {
        height: 2015,
        block_hash: cp_header.block_hash(),
        bits: cp_header.bits,
        time: cp_header.time,
        epoch_start_time: genesis_time,
        recent_timestamps: recent,
    };

    // Connect 2016 (a retarget boundary), 2017, 2018.
    let headers = [header_at(2016), header_at(2017), header_at(2018)];
    let tip = verify_headers(&params, &checkpoint, &headers).expect("real chain must validate");

    assert_eq!(tip.height, 2018);
    assert_eq!(tip.hash, header_at(2018).block_hash());
    assert_eq!(tip.connected.len(), 3);
    // The boundary block kept difficulty 1 (retarget clamped to pow_limit).
    assert_eq!(header_at(2016).bits, 0x1d00_ffff);
}

/// The Rust side of the on-chain retarget differential: a real mainnet claim
/// crossing the height-2016 boundary verifies, and the same claim with forged
/// boundary bits is rejected as `WrongBits`. These are the exact vectors the
/// Solidity `challengeBits` is tested against.
#[test]
fn mainnet_retarget_claim_valid_and_forged() {
    let params = Params::mainnet();
    let genesis_time = header_at(0).time;
    let cp_header = header_at(2015);
    let recent: Vec<u32> = (2005..=2015).map(|h| header_at(h).time).collect();
    let checkpoint = Checkpoint {
        height: 2015,
        block_hash: cp_header.block_hash(),
        bits: cp_header.bits,
        time: cp_header.time,
        epoch_start_time: genesis_time, // first block of the period ending at 2016
        recent_timestamps: recent,
    };

    let cb_bytes = hex::decode(CB_2016).unwrap();
    let cb = Transaction::parse(&cb_bytes).unwrap();
    let order = OrderParams {
        anchor: checkpoint,
        script_pubkey: cb.outputs[0].script_pubkey.clone(),
        min_amount: 1,
        required_confirmations: 2,
    };

    let merkle = MerkleProof::generate(&[cb.txid()], 0).unwrap();
    let headers = vec![header_at(2016), header_at(2017), header_at(2018)];
    let valid = ProofPackage {
        headers,
        payment_block_index: 0,
        tx_bytes: cb_bytes,
        merkle,
    };
    assert_eq!(
        verify_claim(&params, &order, &valid),
        Ok(()),
        "real retarget claim must verify"
    );

    // Forge the difficulty at the boundary (header index 0 == height 2016).
    let mut forged = valid.clone();
    forged.headers[0].bits = 0x1d00_fffe;
    assert!(
        matches!(
            verify_claim(&params, &order, &forged),
            Err(Fraud::Chain(ChainError::WrongBits { height: 2016, .. }))
        ),
        "forged boundary bits must be WrongBits"
    );
}

#[test]
fn rejects_broken_linkage() {
    let params = Params::mainnet();
    let genesis_time = header_at(0).time;
    let recent: Vec<u32> = (2005..=2015).map(|h| header_at(h).time).collect();
    let cp_header = header_at(2015);
    let checkpoint = Checkpoint {
        height: 2015,
        block_hash: Hash256::ZERO, // wrong: 2016 will not link to this
        bits: cp_header.bits,
        time: cp_header.time,
        epoch_start_time: genesis_time,
        recent_timestamps: recent,
    };
    let err = verify_headers(&params, &checkpoint, &[header_at(2016)]).unwrap_err();
    assert!(matches!(
        err,
        keystone_verifier::chain::ChainError::BadLinkage { height: 2016, .. }
    ));
}

#[test]
fn rejects_tampered_proof_of_work() {
    let params = Params::mainnet();
    let genesis_time = header_at(0).time;
    let recent: Vec<u32> = (2005..=2015).map(|h| header_at(h).time).collect();
    let cp_header = header_at(2015);
    let checkpoint = Checkpoint {
        height: 2015,
        block_hash: cp_header.block_hash(),
        bits: cp_header.bits,
        time: cp_header.time,
        epoch_start_time: genesis_time,
        recent_timestamps: recent,
    };

    // Tamper with the nonce: linkage and bits still pass, but PoW must fail.
    let mut bad = header_at(2016);
    bad.nonce ^= 0x1;
    let err = verify_headers(&params, &checkpoint, &[bad]).unwrap_err();
    assert!(
        matches!(
            err,
            keystone_verifier::chain::ChainError::Header { height: 2016, .. }
        ),
        "expected PoW failure, got {err:?}"
    );
}
