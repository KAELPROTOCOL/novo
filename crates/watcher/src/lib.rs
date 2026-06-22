//! Keystone reference watcher.
//!
//! Two responsibilities, both pure functions over chain data so they can be
//! driven by the harness (or production transport) without embedding any RPC:
//!
//!  - **Claiming**: scan the Bitcoin chain for a payment to an order's unique
//!    address and assemble the [`ProofPackage`] a claim commits to.
//!  - **Challenging**: run a claim's package through the reference
//!    [`verify_claim`] and, if it is fraudulent, decide *which* on-chain
//!    challenge defeats it. This is the "at least one honest challenger" that
//!    v1's security rests on.

use keystone_verifier::chain::ChainError;
use keystone_verifier::fraud::{find_fraud, Fraud, OrderParams};
use keystone_verifier::header::BlockHeader;
use keystone_verifier::merkle::MerkleProof;
use keystone_verifier::package::ProofPackage;
use keystone_verifier::params::Params;
use keystone_verifier::tx::Transaction;

/// A block as the watcher sees it: header plus full transactions (it needs the
/// transactions to spot payments and build Merkle proofs).
#[derive(Debug, Clone)]
pub struct ScannedBlock {
    pub header: BlockHeader,
    pub txs: Vec<Transaction>,
}

impl ScannedBlock {
    pub fn txids(&self) -> Vec<keystone_verifier::Hash256> {
        self.txs.iter().map(|t| t.txid()).collect()
    }
}

/// Where a matching payment was found within the watched chain.
#[derive(Debug, Clone)]
pub struct PaymentLocation {
    /// Index of the containing block within the watched `blocks` slice.
    pub block_index: usize,
    /// Index of the paying transaction within that block.
    pub tx_index: u32,
    /// Legacy (txid-preimage) serialization of the paying transaction.
    pub tx_bytes: Vec<u8>,
}

/// Scan `blocks` (anchor's child first) for the first output paying at least
/// `min_amount` sats to `script_pubkey`.
pub fn scan_for_payment(
    blocks: &[ScannedBlock],
    script_pubkey: &[u8],
    min_amount: u64,
) -> Option<PaymentLocation> {
    for (bi, block) in blocks.iter().enumerate() {
        for (ti, tx) in block.txs.iter().enumerate() {
            let pays = tx
                .outputs
                .iter()
                .any(|o| o.script_pubkey == script_pubkey && o.value >= min_amount);
            if pays {
                return Some(PaymentLocation {
                    block_index: bi,
                    tx_index: ti as u32,
                    tx_bytes: tx.serialize_legacy(),
                });
            }
        }
    }
    None
}

/// Assemble the proof package for a located payment over the watched chain.
pub fn build_package(blocks: &[ScannedBlock], loc: &PaymentLocation) -> ProofPackage {
    let headers = blocks.iter().map(|b| b.header.clone()).collect();
    let txids = blocks[loc.block_index].txids();
    let merkle =
        MerkleProof::generate(&txids, loc.tx_index).expect("payment index is within its block");
    ProofPackage {
        headers,
        payment_block_index: loc.block_index as u32,
        tx_bytes: loc.tx_bytes.clone(),
        merkle,
    }
}

/// The on-chain action a challenger should take to defeat a fraudulent claim.
/// Header-indexed variants carry the index into the package's `headers`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Challenge {
    Pow(u32),
    Linkage(u32),
    Bits(u32),
    Timestamp(u32),
    Confirmations,
    Merkle,
    Payment,
    /// The reference detected a fraud with no dedicated v1 on-chain challenge.
    /// Today this is only reached for structurally malformed packages, which
    /// the `Settler` already rejects at claim time (`BtcProofLib.locate`), so a
    /// live claim never carries one. Recorded for honesty.
    ReferenceOnly(Fraud),
}

/// Decide whether and how to challenge a claim. `None` means the claim is valid
/// and must be allowed to finalize.
pub fn assess_claim(
    params: &Params,
    order: &OrderParams,
    package: &ProofPackage,
) -> Option<Challenge> {
    let fraud = find_fraud(params, order, package)?;
    // Map a reference fraud to the matching on-chain challenge. Header-indexed
    // chain faults convert their height to an index into `headers`.
    let to_index = |height: u32| height.saturating_sub(order.anchor.height + 1);
    let challenge = match &fraud {
        Fraud::Chain(ChainError::Header { height, .. }) => Challenge::Pow(to_index(*height)),
        Fraud::Chain(ChainError::BadLinkage { height, .. }) => {
            Challenge::Linkage(to_index(*height))
        }
        Fraud::Chain(ChainError::WrongBits { height, .. }) => Challenge::Bits(to_index(*height)),
        Fraud::Chain(ChainError::TimeTooOld { height, .. }) => {
            Challenge::Timestamp(to_index(*height))
        }
        Fraud::InsufficientConfirmations { .. } => Challenge::Confirmations,
        Fraud::MerkleInvalid(_) => Challenge::Merkle,
        // Non-canonical (e.g. SegWit-wire) tx_bytes hash to the wrong txid, so
        // the on-chain Merkle challenge defeats them.
        Fraud::NonCanonicalTx => Challenge::Merkle,
        Fraud::PaymentMissing { .. } => Challenge::Payment,
        // Only structurally malformed packages remain, rejected at claim time.
        _ => Challenge::ReferenceOnly(fraud),
    };
    Some(challenge)
}

#[cfg(test)]
mod tests {
    use super::*;
    use keystone_verifier::builder::{coinbase, mine_block, payment_tx};
    use keystone_verifier::chain::Checkpoint;
    use keystone_verifier::Hash256;

    const SCRIPT: [u8; 6] = [0x00, 0x14, 0xaa, 0xbb, 0xcc, 0xdd];
    const AMOUNT: u64 = 250_000;

    /// Build an anchor + a `depth`-block chain whose first block pays the order.
    fn setup(depth: u32) -> (Params, OrderParams, Vec<ScannedBlock>) {
        setup_paying(depth, &SCRIPT)
    }

    /// Like [`setup`] but the payment goes to an arbitrary `script`.
    fn setup_paying(depth: u32, script: &[u8]) -> (Params, OrderParams, Vec<ScannedBlock>) {
        let params = Params::regtest();
        let anchor_blk = mine_block(
            &params,
            Hash256::ZERO,
            &[coinbase(0, 0, vec![0x51])],
            1_700_000_000,
        );
        let anchor = Checkpoint {
            height: 100,
            block_hash: anchor_blk.header.block_hash(),
            bits: params.pow_limit_bits,
            time: anchor_blk.header.time,
            epoch_start_time: anchor_blk.header.time,
            recent_timestamps: (0..11)
                .map(|i| anchor_blk.header.time - 600 * (10 - i))
                .collect(),
        };

        let cb = coinbase(1, 50_0000_0000, vec![0x6a]);
        let pay = payment_tx(cb.txid(), 0, script.to_vec(), AMOUNT);
        let b0 = mine_block(
            &params,
            anchor.block_hash,
            &[cb.clone(), pay.clone()],
            anchor.time + 600,
        );
        let mut blocks = vec![ScannedBlock {
            header: b0.header.clone(),
            txs: vec![cb, pay],
        }];
        let mut prev = b0.header.block_hash();
        let mut t = b0.header.time;
        for i in 1..depth {
            t += 600;
            let cbn = coinbase(100 + i, 0, vec![0x51]);
            let b = mine_block(&params, prev, std::slice::from_ref(&cbn), t);
            prev = b.header.block_hash();
            blocks.push(ScannedBlock {
                header: b.header,
                txs: vec![cbn],
            });
        }

        let order = OrderParams {
            anchor,
            script_pubkey: SCRIPT.to_vec(),
            min_amount: AMOUNT,
            required_confirmations: 6,
        };
        (params, order, blocks)
    }

    #[test]
    fn finds_payment_and_builds_valid_package() {
        let (params, order, blocks) = setup(6);
        let loc = scan_for_payment(&blocks, &SCRIPT, AMOUNT).expect("payment found");
        assert_eq!(loc.block_index, 0);
        assert_eq!(loc.tx_index, 1);

        let pkg = build_package(&blocks, &loc);
        // The watcher's package must be judged valid by the reference.
        assert_eq!(assess_claim(&params, &order, &pkg), None);
    }

    #[test]
    fn no_payment_when_amount_too_high() {
        let (_p, _o, blocks) = setup(6);
        assert!(scan_for_payment(&blocks, &SCRIPT, AMOUNT + 1).is_none());
    }

    #[test]
    fn challenger_maps_short_chain_to_confirmations() {
        let (params, order, blocks) = setup(3); // only 3 confs, need 6
        let loc = scan_for_payment(&blocks, &SCRIPT, AMOUNT).unwrap();
        let pkg = build_package(&blocks, &loc);
        assert_eq!(
            assess_claim(&params, &order, &pkg),
            Some(Challenge::Confirmations)
        );
    }

    #[test]
    fn challenger_maps_broken_link_to_linkage_with_index() {
        let (params, order, mut blocks) = setup(6);
        blocks[2].header.prev_blockhash = Hash256::ZERO;
        while blocks[2].header.check_pow().is_err() {
            blocks[2].header.nonce += 1;
        }
        let loc = scan_for_payment(&blocks, &SCRIPT, AMOUNT).unwrap();
        let pkg = build_package(&blocks, &loc);
        // Block index 2 == header index 2 (anchor height 100, headers start 101).
        assert_eq!(
            assess_claim(&params, &order, &pkg),
            Some(Challenge::Linkage(2))
        );
    }

    /// Completeness: every fraud a *live* claim can carry maps to a concrete
    /// on-chain challenge (nothing falls through to `ReferenceOnly`). Structural
    /// faults are excluded because the Settler rejects them at claim time.
    #[test]
    fn every_live_fraud_has_a_concrete_onchain_challenge() {
        let (params, order, blocks) = setup(6);
        let base = build_package(
            &blocks,
            &scan_for_payment(&blocks, &SCRIPT, AMOUNT).unwrap(),
        );

        let mine = |h: &mut keystone_verifier::BlockHeader| {
            while h.check_pow().is_err() {
                h.nonce += 1;
            }
        };

        // pow
        let mut p = base.clone();
        p.headers[2].nonce ^= 0xffff_ffff;
        assert_eq!(assess_claim(&params, &order, &p), Some(Challenge::Pow(2)));

        // linkage
        let mut p = base.clone();
        p.headers[1].prev_blockhash = Hash256::ZERO;
        mine(&mut p.headers[1]);
        assert_eq!(
            assess_claim(&params, &order, &p),
            Some(Challenge::Linkage(1))
        );

        // bits
        let mut p = base.clone();
        p.headers[1].bits = 0x207f_fffe;
        assert_eq!(assess_claim(&params, &order, &p), Some(Challenge::Bits(1)));

        // timestamp (median-time-past)
        let mut p = base.clone();
        p.headers[5].time = order.anchor.time - 6000;
        mine(&mut p.headers[5]);
        assert_eq!(
            assess_claim(&params, &order, &p),
            Some(Challenge::Timestamp(5))
        );

        // merkle
        let mut p = base.clone();
        p.merkle.siblings[0] = Hash256::ZERO;
        assert_eq!(assess_claim(&params, &order, &p), Some(Challenge::Merkle));

        // non-canonical tx_bytes (SegWit wire) -> defeated on-chain by Merkle
        let mut p = base.clone();
        let tx = p.payment_tx().unwrap();
        p.tx_bytes = keystone_verifier::builder::serialize_segwit_wire(&tx, &[vec![vec![1u8; 8]]]);
        assert_eq!(assess_claim(&params, &order, &p), Some(Challenge::Merkle));

        // confirmations (short chain)
        let (_p2, _o2, short) = setup(3);
        let spkg = build_package(&short, &scan_for_payment(&short, &SCRIPT, AMOUNT).unwrap());
        assert_eq!(
            assess_claim(&params, &order, &spkg),
            Some(Challenge::Confirmations)
        );

        // payment (pays a different script than the order)
        let wrong = vec![0x00u8, 0x14, 9, 9, 9, 9];
        let (_pp, _oo, wblocks) = setup_paying(6, &wrong);
        let wpkg = build_package(
            &wblocks,
            &scan_for_payment(&wblocks, &wrong, AMOUNT).unwrap(),
        );
        assert_eq!(
            assess_claim(&params, &order, &wpkg),
            Some(Challenge::Payment)
        );
    }
}
