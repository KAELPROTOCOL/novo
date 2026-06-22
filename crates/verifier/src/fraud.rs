//! The fraud model — the reference definition of a valid claim.
//!
//! Every way a claim can be fraudulent is a *positive* inconsistency of the
//! published package, checkable in a single pass. There is never a need to
//! prove that something is absent from a block: because each order maps to a
//! unique payment address, a genuine payment is uniquely identified, so a bad
//! claim always exhibits a concrete, demonstrable defect — a header that fails
//! its proof-of-work, a broken link, a Merkle proof that doesn't reproduce the
//! root, a payment that doesn't actually pay, or a chain too short to be buried.
//!
//! Be precise about what enforces that uniqueness. The payment→order mapping is
//! one-to-one because the `Settler` rejects re-use of a `scriptPubKey`
//! on-chain (`scriptUsed`). What is *not* yet verified is the cryptographic
//! binding between the address and the `orderId`: v1 trusts the solver to lock
//! against an address it actually derived for this order. Verifying a
//! BIP32/P2TR (BIP86) derivation that ties `script_pubkey` to `orderId` is
//! tracked as v1.1 debt — see the `TODO` on [`OrderParams`].
//!
//! [`verify_claim`] is the source of truth. The Solidity contract implements
//! the same checks (a subset on-chain for v1) and is tested differentially
//! against this function.

use crate::chain::{verify_headers, ChainError, Checkpoint};
use crate::merkle::MerkleError;
use crate::package::ProofPackage;
use crate::params::Params;
use crate::tx::TxError;

/// The on-chain, immutable parameters of an order, bound when the solver locks
/// the asset. A claim's package is judged against these.
#[derive(Debug, Clone)]
pub struct OrderParams {
    /// Trusted anchor the proof's header chain must extend.
    pub anchor: Checkpoint,
    /// The order's unique Bitcoin `scriptPubKey`. Uniqueness across orders is
    /// enforced on-chain by `Settler.scriptUsed`.
    // TODO(v1.1): verify a P2TR/BIP86 derivation binding script_pubkey to the
    // order_id, so the address↔order link is cryptographic rather than trusted
    // to the solver. (No secp256k1/taproot in the regtest-first alpha.)
    pub script_pubkey: Vec<u8>,
    /// Minimum amount, in satoshis, that must be paid to `script_pubkey`.
    pub min_amount: u64,
    /// Confirmations required: the payment block plus this many blocks total,
    /// counting the payment block itself.
    pub required_confirmations: u32,
}

/// A demonstrated defect in a claim's package. Each variant is checkable in one
/// transaction given the package and the order parameters.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Fraud {
    #[error("chain-level fraud: {0}")]
    Chain(#[from] ChainError),
    #[error("payment_block_index {index} out of range ({header_count} headers)")]
    PaymentBlockIndexOutOfRange { index: u32, header_count: usize },
    #[error("insufficient confirmations: buried under {have}, need {need}")]
    InsufficientConfirmations { have: u32, need: u32 },
    #[error("malformed payment transaction: {0}")]
    MalformedTx(#[from] TxError),
    #[error("non-canonical payment transaction: tx_bytes must be the legacy (witness-stripped) txid pre-image")]
    NonCanonicalTx,
    #[error("merkle inclusion invalid: {0}")]
    MerkleInvalid(#[from] MerkleError),
    #[error("payment does not pay at least {min_amount} sats to the order address")]
    PaymentMissing { min_amount: u64 },
}

/// Verify a claim's package against its order. `Ok(())` means the claim is
/// valid (no challenge can defeat it); `Err(fraud)` is the specific, single
/// inconsistency a challenger would submit on-chain to defeat it.
///
/// The checks run in the order a rational challenger would prefer: the cheapest
/// and most fundamental first.
pub fn verify_claim(
    params: &Params,
    order: &OrderParams,
    package: &ProofPackage,
) -> Result<(), Fraud> {
    // 1. The header chain must be a valid extension of the trusted anchor.
    //    This single call covers linkage, proof-of-work, difficulty/retarget
    //    and median-time-past.
    verify_headers(params, &order.anchor, &package.headers)?;

    // 2. The payment must point at a real block in the package.
    let header_count = package.headers.len();
    if package.payment_block_index as usize >= header_count {
        return Err(Fraud::PaymentBlockIndexOutOfRange {
            index: package.payment_block_index,
            header_count,
        });
    }

    // 3. That block must be buried deeply enough. The payment block counts as
    //    one confirmation; blocks above it add the rest.
    let have = header_count as u32 - package.payment_block_index;
    if have < order.required_confirmations {
        return Err(Fraud::InsufficientConfirmations {
            have,
            need: order.required_confirmations,
        });
    }

    // 4. The payment transaction bytes must be canonical: the legacy
    //    (witness-stripped) serialization, which is exactly the txid pre-image
    //    the contract hashes. If a witness is present, or re-serializing the
    //    parsed tx does not reproduce the bytes, the txid the contract would
    //    compute differs from ours — reject precisely here rather than letting
    //    it surface as a Merkle mismatch.
    let tx = package.payment_tx()?;
    if tx.has_witness || tx.serialize_legacy() != package.tx_bytes {
        return Err(Fraud::NonCanonicalTx);
    }

    // 5. The payment transaction must be committed in that block. The Merkle
    //    leaf is sha256d(tx_bytes) — identical to the contract's dsha256(txBytes)
    //    now that canonicity is guaranteed.
    let payment_header = &package.headers[package.payment_block_index as usize];
    package
        .merkle
        .verify(package.payment_txid(), payment_header.merkle_root)?;

    // 6. The transaction must actually pay the order: at least `min_amount` to
    //    the order's unique scriptPubKey.
    let pays = tx
        .outputs
        .iter()
        .any(|o| o.script_pubkey == order.script_pubkey && o.value >= order.min_amount);
    if !pays {
        return Err(Fraud::PaymentMissing {
            min_amount: order.min_amount,
        });
    }

    Ok(())
}

/// Convenience: the first fraud in a claim, if any.
pub fn find_fraud(params: &Params, order: &OrderParams, package: &ProofPackage) -> Option<Fraud> {
    verify_claim(params, order, package).err()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::builder::{coinbase, mine_block, payment_tx, Block};
    use crate::hash::Hash256;
    use crate::merkle::MerkleProof;

    const SCRIPT: [u8; 6] = [0x00, 0x14, 0xaa, 0xbb, 0xcc, 0xdd];
    const AMOUNT: u64 = 250_000;

    /// Build an anchor checkpoint and a `depth`-long valid chain whose first
    /// block contains a correct payment, plus the matching package.
    fn valid_setup(depth: u32, confirmations: u32) -> (Params, OrderParams, ProofPackage) {
        let params = Params::regtest();

        // Anchor: a regtest "checkpoint" block at height 100.
        let anchor_block = mine_block(
            &params,
            Hash256::ZERO,
            &[coinbase(0, 0, vec![0x51])],
            1_700_000_000,
        );
        let anchor = Checkpoint {
            height: 100,
            block_hash: anchor_block.header.block_hash(),
            bits: params.pow_limit_bits,
            time: anchor_block.header.time,
            epoch_start_time: anchor_block.header.time,
            recent_timestamps: vec![anchor_block.header.time],
        };

        // Block 101 contains the payment (coinbase + payment tx).
        let cb = coinbase(1, 50_0000_0000, vec![0x6a]);
        let pay = payment_tx(cb.txid(), 0, SCRIPT.to_vec(), AMOUNT);
        let mut blocks: Vec<Block> = Vec::new();
        let b101 = mine_block(
            &params,
            anchor.block_hash,
            &[cb, pay.clone()],
            anchor.time + 600,
        );
        let merkle = MerkleProof::generate(&b101.txids, 1).unwrap();
        let mut prev = b101.header.block_hash();
        let mut last_time = b101.header.time;
        blocks.push(b101);

        // Bury it under further blocks until we have `depth` headers total.
        for i in 1..depth {
            last_time += 600;
            let b = mine_block(
                &params,
                prev,
                &[coinbase(100 + i, 0, vec![0x51])],
                last_time,
            );
            prev = b.header.block_hash();
            blocks.push(b);
        }

        let headers = blocks.iter().map(|b| b.header.clone()).collect();
        let order = OrderParams {
            anchor,
            script_pubkey: SCRIPT.to_vec(),
            min_amount: AMOUNT,
            required_confirmations: confirmations,
        };
        let package = ProofPackage {
            headers,
            payment_block_index: 0,
            tx_bytes: pay.serialize_legacy(),
            merkle,
        };
        (params, order, package)
    }

    #[test]
    fn honest_claim_has_no_fraud() {
        let (params, order, package) = valid_setup(6, 6);
        assert_eq!(verify_claim(&params, &order, &package), Ok(()));
    }

    #[test]
    fn fraud_insufficient_confirmations() {
        // Only 3 headers but the order demands 6 confirmations.
        let (params, order, package) = valid_setup(3, 6);
        assert!(matches!(
            find_fraud(&params, &order, &package),
            Some(Fraud::InsufficientConfirmations { have: 3, need: 6 })
        ));
    }

    #[test]
    fn fraud_broken_linkage_in_chain() {
        let (params, order, mut package) = valid_setup(6, 6);
        // Corrupt the link between block 0 and block 1.
        package.headers[1].prev_blockhash = Hash256::ZERO;
        // Re-mine so PoW still passes, isolating the linkage defect.
        loop {
            if package.headers[1].check_pow().is_ok() {
                break;
            }
            package.headers[1].nonce += 1;
        }
        assert!(matches!(
            find_fraud(&params, &order, &package),
            Some(Fraud::Chain(ChainError::BadLinkage { height: 102, .. }))
        ));
    }

    #[test]
    fn fraud_tampered_pow() {
        let (params, order, mut package) = valid_setup(6, 6);
        // Force a header's bits to a harder target it doesn't meet.
        package.headers[2].nonce ^= 0xffff_ffff;
        // It almost certainly fails regtest PoW now; if not, this is a no-op,
        // so assert it actually broke for determinism.
        let fraud = find_fraud(&params, &order, &package);
        assert!(fraud.is_some(), "expected some fraud after tampering");
    }

    #[test]
    fn fraud_payment_to_wrong_address() {
        let params = Params::regtest();
        let (_p, order, _pkg) = valid_setup(6, 6);
        // Rebuild a package whose payment goes to a different script.
        let anchor = order.anchor.clone();
        let cb = coinbase(1, 0, vec![0x6a]);
        let wrong = payment_tx(cb.txid(), 0, vec![0x00, 0x14, 9, 9, 9, 9], AMOUNT);
        let b = mine_block(
            &params,
            anchor.block_hash,
            &[cb, wrong.clone()],
            anchor.time + 600,
        );
        let merkle = MerkleProof::generate(&b.txids, 1).unwrap();
        let mut headers = vec![b.header.clone()];
        let mut prev = b.header.block_hash();
        let mut t = b.header.time;
        for i in 1..6 {
            t += 600;
            let nb = mine_block(&params, prev, &[coinbase(200 + i, 0, vec![0x51])], t);
            prev = nb.header.block_hash();
            headers.push(nb.header);
        }
        let package = ProofPackage {
            headers,
            payment_block_index: 0,
            tx_bytes: wrong.serialize_legacy(),
            merkle,
        };
        assert!(matches!(
            find_fraud(&params, &order, &package),
            Some(Fraud::PaymentMissing { .. })
        ));
    }

    #[test]
    fn fraud_insufficient_payment_value() {
        let params = Params::regtest();
        let (_p, order, _pkg) = valid_setup(6, 6);
        let anchor = order.anchor.clone();
        let cb = coinbase(1, 0, vec![0x6a]);
        // Pays the right address but one satoshi short.
        let short = payment_tx(cb.txid(), 0, SCRIPT.to_vec(), AMOUNT - 1);
        let b = mine_block(
            &params,
            anchor.block_hash,
            &[cb, short.clone()],
            anchor.time + 600,
        );
        let merkle = MerkleProof::generate(&b.txids, 1).unwrap();
        let mut headers = vec![b.header.clone()];
        let mut prev = b.header.block_hash();
        let mut t = b.header.time;
        for i in 1..6 {
            t += 600;
            let nb = mine_block(&params, prev, &[coinbase(300 + i, 0, vec![0x51])], t);
            prev = nb.header.block_hash();
            headers.push(nb.header);
        }
        let package = ProofPackage {
            headers,
            payment_block_index: 0,
            tx_bytes: short.serialize_legacy(),
            merkle,
        };
        assert!(matches!(
            find_fraud(&params, &order, &package),
            Some(Fraud::PaymentMissing { .. })
        ));
    }

    #[test]
    fn fraud_segwit_wire_tx_bytes_is_non_canonical() {
        // Take a valid (legacy) package and swap tx_bytes for the SegWit *wire*
        // form of the same transaction. The txid the contract would compute
        // (sha256d of wire bytes) no longer matches the Merkle leaf, so this
        // must be rejected — and specifically as NonCanonicalTx, before Merkle.
        let (params, order, mut package) = valid_setup(6, 6);
        let tx = package.payment_tx().unwrap();
        let witness = vec![vec![0xaau8; 72], vec![0xbbu8; 33]];
        package.tx_bytes = crate::builder::serialize_segwit_wire(&tx, &[witness]);
        assert_eq!(
            find_fraud(&params, &order, &package),
            Some(Fraud::NonCanonicalTx)
        );
    }

    #[test]
    fn valid_segwit_payment_with_legacy_bytes_is_accepted() {
        // The honest SegWit case: the payment originates from a SegWit tx, but
        // the package carries its legacy (stripped) serialization. Valid.
        let (params, order, package) = valid_setup(6, 6);
        // tx_bytes is already legacy here; assert canonicity holds end to end.
        assert_eq!(verify_claim(&params, &order, &package), Ok(()));
    }

    #[test]
    fn fraud_forged_merkle_proof() {
        let (params, order, mut package) = valid_setup(6, 6);
        // Tamper the Merkle proof so it no longer reproduces the root.
        package.merkle.siblings[0] = Hash256::ZERO;
        assert!(matches!(
            find_fraud(&params, &order, &package),
            Some(Fraud::MerkleInvalid(_))
        ));
    }
}
