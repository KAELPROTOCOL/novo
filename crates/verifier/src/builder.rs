//! Deterministic regtest block/transaction construction.
//!
//! Used by the fraud-package tests and the end-to-end harness. Regtest's target
//! is so easy that "mining" a header is just trying a few nonces, so block
//! creation is instant and fully deterministic.

use crate::hash::Hash256;
use crate::header::BlockHeader;
use crate::merkle::merkle_root;
use crate::params::Params;
use crate::tx::{OutPoint, Transaction, TxIn, TxOut};

/// A coinbase-style transaction (null input), used to fill the first slot of a
/// block. Its only job here is to be a valid, distinct transaction.
pub fn coinbase(tag: u32, reward: u64, script_pubkey: Vec<u8>) -> Transaction {
    Transaction {
        version: 1,
        inputs: vec![TxIn {
            previous_output: OutPoint {
                txid: Hash256::ZERO,
                vout: 0xffff_ffff,
            },
            // `tag` keeps coinbases of different blocks distinct (like BIP34).
            script_sig: tag.to_le_bytes().to_vec(),
            sequence: 0xffff_ffff,
        }],
        outputs: vec![TxOut {
            value: reward,
            script_pubkey,
        }],
        lock_time: 0,
        has_witness: false,
    }
}

/// A simple 1-input, 1-output payment transaction spending a given outpoint.
pub fn payment_tx(
    spend_txid: Hash256,
    spend_vout: u32,
    to_script: Vec<u8>,
    value: u64,
) -> Transaction {
    Transaction {
        version: 2,
        inputs: vec![TxIn {
            previous_output: OutPoint {
                txid: spend_txid,
                vout: spend_vout,
            },
            script_sig: vec![],
            sequence: 0xffff_ffff,
        }],
        outputs: vec![TxOut {
            value,
            script_pubkey: to_script,
        }],
        lock_time: 0,
        has_witness: false,
    }
}

/// A mined regtest block: its header plus the txids it commits to.
pub struct Block {
    pub header: BlockHeader,
    pub txids: Vec<Hash256>,
}

/// Assemble and mine a regtest block on top of `prev_hash`.
pub fn mine_block(
    params: &Params,
    prev_hash: Hash256,
    txs: &[Transaction],
    time: u32,
) -> Block {
    let txids: Vec<Hash256> = txs.iter().map(|t| t.txid()).collect();
    let root = merkle_root(&txids).expect("block has at least one transaction");

    let mut header = BlockHeader {
        version: 0x2000_0000,
        prev_blockhash: prev_hash,
        merkle_root: root,
        time,
        bits: params.pow_limit_bits,
        nonce: 0,
    };
    // Regtest target is enormous, so a valid nonce is found almost immediately.
    loop {
        if header.check_pow().is_ok() {
            break;
        }
        header.nonce += 1;
    }
    Block {
        header,
        txids,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mined_regtest_block_is_self_consistent() {
        let p = Params::regtest();
        let cb = coinbase(1, 50_0000_0000, vec![0x6a]);
        let pay = payment_tx(cb.txid(), 0, vec![0x00, 0x14, 0xde, 0xad], 12345);
        let block = mine_block(&p, Hash256::ZERO, &[cb, pay], 1_700_000_000);

        // PoW holds and merkle root matches the txids.
        assert!(block.header.check_pow().is_ok());
        assert_eq!(
            block.header.merkle_root,
            merkle_root(&block.txids).unwrap()
        );
    }
}
