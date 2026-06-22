//! Merkle inclusion against a real block (mainnet block 170, the first block
//! containing a value transfer: Satoshi -> Hal Finney).

use keystone_verifier::merkle::{merkle_root, MerkleProof};
use keystone_verifier::{BlockHeader, Hash256};

const BLOCK_170_HEADER: &str = "0100000055bd840a78798ad0da853f68974f3d183e2bd1db6a842c1\
feecf222a00000000ff104ccb05421ab93e63f8c3ce5c2c2e9dbb37de2764b3a3175c8166562cac7d51b96a49\
ffff001d283e9e70";

const COINBASE_TXID: &str = "b1fea52486ce0c62bb442b530a3f0132b826c74e473d1f2c220bfa78111c5082";
const PAYMENT_TXID: &str = "f4184fc596403b9d638783cf57adfe4c75c605f6356fbc91338530e9831e9e16";

fn h(s: &str) -> Hash256 {
    Hash256::from_hex(s).unwrap()
}

#[test]
fn merkle_root_reconstructs_real_block_header_commitment() {
    let header =
        BlockHeader::parse(&hex::decode(BLOCK_170_HEADER.replace('\n', "")).unwrap()).unwrap();
    let txids = [h(COINBASE_TXID), h(PAYMENT_TXID)];

    let root = merkle_root(&txids).unwrap();
    // The root we compute from the txids must equal what the real header commits to.
    assert_eq!(root, header.merkle_root);
}

#[test]
fn payment_inclusion_proof_verifies_against_header() {
    let header =
        BlockHeader::parse(&hex::decode(BLOCK_170_HEADER.replace('\n', "")).unwrap()).unwrap();
    let txids = [h(COINBASE_TXID), h(PAYMENT_TXID)];

    // Generated proof for the payment (index 1) matches the explorer's proof:
    // a single sibling (the coinbase) on the right path.
    let proof = MerkleProof::generate(&txids, 1).unwrap();
    assert_eq!(proof.total_transactions, 2);
    assert_eq!(proof.siblings, vec![h(COINBASE_TXID)]);
    proof
        .verify(h(PAYMENT_TXID), header.merkle_root)
        .expect("payment must be proven under the real header root");
}

#[test]
fn forged_payment_does_not_verify() {
    let header =
        BlockHeader::parse(&hex::decode(BLOCK_170_HEADER.replace('\n', "")).unwrap()).unwrap();
    let proof = MerkleProof {
        tx_index: 1,
        total_transactions: 2,
        siblings: vec![h(COINBASE_TXID)],
    };
    // A different (forged) txid at the same position cannot match the root.
    assert!(proof.verify(h(COINBASE_TXID), header.merkle_root).is_err());
}
