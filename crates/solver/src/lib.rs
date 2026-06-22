//! Keystone reference solver.
//!
//! The solver fronts an asset on the destination chain against a future Bitcoin
//! payment. Its on-chain actions are thin (open an order, reclaim it if it
//! expires unpaid); the logic worth capturing in a reference is *what* order to
//! open — above all, the "unique address per order" invariant that makes every
//! dispute a positive inconsistency rather than a proof of absence.

use keystone_verifier::sha256;

/// Everything needed to open an order. `script_pubkey` must be unique across
/// all live orders (the Settler enforces this on-chain too).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrderSpec {
    /// Recipient of the locked asset once the payment is proven.
    pub beneficiary: [u8; 20],
    /// The anchor checkpoint id this order's proofs must extend.
    pub checkpoint_id: [u8; 32],
    /// The order's unique Bitcoin scriptPubKey.
    pub script_pubkey: Vec<u8>,
    /// Minimum satoshis that must be paid to `script_pubkey`.
    pub min_amount_sats: u64,
    /// Confirmation depth required before a claim can be valid.
    pub required_confirmations: u32,
    /// Unix time after which an unpaid order may be refunded to the solver.
    pub expiry: u64,
    /// Bond a claimer must post (and forfeits if the claim is fraudulent).
    pub required_bond_wei: u128,
    /// Asset amount to lock, in wei.
    pub asset_amount_wei: u128,
}

/// Derive a deterministic, unique P2WPKH-shaped scriptPubKey from a per-order
/// seed. In production each order gets a freshly derived address; here we make
/// it reproducible for tests and the harness. Layout: `OP_0 <20-byte hash>`.
pub fn unique_script(seed: &[u8]) -> Vec<u8> {
    let h = sha256(seed);
    let mut script = Vec::with_capacity(22);
    script.push(0x00); // OP_0
    script.push(0x14); // push 20 bytes
    script.extend_from_slice(&h[..20]);
    script
}

/// Whether the solver should reclaim an order: it is still unpaid (no
/// finalizable claim) and the expiry has passed.
pub fn should_refund(now: u64, expiry: u64, has_live_claim: bool) -> bool {
    !has_live_claim && now >= expiry
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unique_script_is_well_formed_and_distinct() {
        let a = unique_script(b"order-1");
        let b = unique_script(b"order-2");
        assert_eq!(a.len(), 22);
        assert_eq!(a[0], 0x00);
        assert_eq!(a[1], 0x14);
        assert_ne!(a, b, "different seeds must give different addresses");
        // Deterministic.
        assert_eq!(a, unique_script(b"order-1"));
    }

    #[test]
    fn refund_only_after_expiry_and_without_claim() {
        assert!(!should_refund(100, 200, false)); // not yet expired
        assert!(!should_refund(250, 200, true)); // claimed
        assert!(should_refund(250, 200, false)); // expired, unpaid
    }
}
