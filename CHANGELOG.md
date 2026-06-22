# Changelog

## On-chain retarget + mainnet differential vectors (`feat/onchain-retarget`)

Closes the last `MAINNET-PREREQUISITE` from PR1: full Bitcoin difficulty
retargeting is now verified on-chain, byte-identically to the Rust oracle.

### T1 — Retarget arithmetic on-chain
- **`BtcProofLib`:** added `toCompact` (exact mirror of `u256::to_compact`,
  incl. the top-mantissa-bit shift), `nextTarget` (mirror of
  `chain::calculate_next_target`: clamp span to `[t/4, t*4]`, scale, cap at
  `powLimit`; saturating overflow path collapses to `powLimit` as Rust's
  `mul_u64` does). Replaced `bitsFraud` with a retarget-aware version computing
  `expected_bits(i)` from the checkpoint context (`bits/time/epochStartTime/
  height`) + network `RetargetParams` — constant within a period, recomputed on
  a 2016-block boundary, using `epochStartTime` as the deep period-start scalar.
- **`Settler`:** network difficulty params are now constructor immutables
  (`noRetargeting`, `powLimit`, `powTargetTimespan`, `retargetInterval`);
  `challengeBits` passes the full checkpoint context. The `MAINNET-PREREQUISITE`
  comment is removed.
- **Proven by:** `test/BtcMath.t.sol` — `toCompact`/`nextTarget` match the Rust
  reference on real values (`0x1d00ffff`, `0x1b04864c`, `0x17009d2a`, the
  block-2016 clamp, on-target, and faster-blocks cases).

### T2 — Mainnet differential vectors crossing a retarget boundary
- **`gen_vectors`:** a `mainnet` section with a checkpoint at height 2015
  (`epochStartTime` = genesis time = start of the period ending at 2016,
  `bits/time` real, 11 real `recentTimestamps`); payment = the single coinbase
  of block 2016. Two cases, **self-validated by the oracle before serialization**:
  `valid_retarget` (correct boundary bits ⇒ `verify_claim` `Ok`) and
  `forged_retarget_bits` (wrong boundary bits ⇒ `Chain(WrongBits)`). The package
  carries ~3 headers, not 2016 — the deep period-start enters as a checkpoint
  scalar.
- **`test/Differential.t.sol`:** a mainnet-configured `Settler`
  (`noRetargeting = false`, mainnet `powLimit`); `test_validRetarget_finalizes`
  (survives `challengeBits` and finalizes) and `test_forgedRetargetBits_defeated`
  (defeated by `challengeBits` at the boundary index).
- **`tests/real_chain.rs`:** `mainnet_retarget_claim_valid_and_forged` — the Rust
  side of the same differential on real headers.

### T3 — Docs
- README parity table: difficulty row is now `✅ (full retarget)` on-chain; the
  retarget "remaining blocker" paragraph is replaced — remaining mainnet
  blockers are operational (production params, audit, v1.1 P2TR binding).

### Scope held
Harness/e2e remain on regtest (`no_retargeting`) and green. No
secp256k1/taproot added. Suite: Rust + Foundry green, clippy `-D warnings` clean.

## PR1 review fixes (`fix/pr1-review`)

Mother-rule held throughout: the Rust reference (`crates/verifier`) is the
oracle, and the Solidity contracts must return the same verdict for the same
`ProofPackage`. Every fix ships with a fixture that fails before and passes
after. No `secp256k1`/taproot/BIP32 was added (marked debt, not scope).

### T1 — `tx_bytes` is the legacy (txid pre-image) serialization  [BLOCKER]
- **Changed:** `ProofPackage::payment_txid()` = `sha256d(tx_bytes)` (identical to
  the contract's `dsha256(txBytes)`). `verify_claim` now uses it as the Merkle
  leaf and adds an explicit canonicity check — `has_witness` or
  `serialize_legacy() != tx_bytes` ⇒ new `Fraud::NonCanonicalTx` — evaluated in
  order chain → index → confirmations → **tx-canonical** → merkle → payment.
  Solidity unchanged (already assumes legacy); NatSpec now states the
  requirement and that wire-bytes are defeated by `challengeMerkle`.
- **Proven by:** `tx::segwit_txid_is_over_legacy_serialization` (real mainnet
  SegWit tx `d41f5de4…`); `fraud::fraud_segwit_wire_tx_bytes_is_non_canonical`;
  fixtures `valid_segwit` (finalizes) and `segwit_wire_txbytes` (defeated —
  `NonCanonicalTx` in Rust, `challengeMerkle` on-chain).

### T2 — Merkle `total_transactions` + CVE-2012-2459 guard
- **Changed:** `MerkleProof` gained `total_transactions`. `verify`/`compute_root`
  reject out-of-range index, require `siblings.len()` to equal the depth implied
  by the tx count (`MerkleError::BadShape`), and enforce canonical odd-node
  duplication — the last node of an odd level must be hashed with itself
  (`MerkleError::ForgedDuplicate`). Package layout gained `u32
  total_transactions` after `merkleIndex`; mirrored in `BtcProofLib.locate` and
  `merkleFraud` (with `_depthFor` + width tracking).
- **Proven by:** `merkle::wrong_depth_is_bad_shape`,
  `merkle::forged_odd_duplicate_is_rejected`; fixtures `merkle_bad_depth` and
  `merkle_forged_duplicate` (defeated on both sides); honest proofs for
  `n ∈ {1,2,3,4,5,7,8,9,16,19}` still green.

### T3 — On-chain catalogue completeness: MTP + retarget marker
- **Changed:** `CheckpointRegistry.Checkpoint` gained `epochStartTime` and
  `uint32[11] recentTimestamps`; `setCheckpoint` updated. Added
  `BtcProofLib.timestampFraud` and `Settler.challengeTimestamp` (median-time-past
  on-chain). `Settler.claim` now validates structural well-formedness
  (`BtcProofLib.locate`) so no un-challengeable malformed claim can finalize.
  Watcher gained `Challenge::Timestamp` and maps `TimeTooOld` → `Timestamp`,
  `NonCanonicalTx` → `Merkle`.
- **Proven by:** fixture `mtp_violation` (defeated by `challengeTimestamp`);
  `watcher::every_live_fraud_has_a_concrete_onchain_challenge` (completeness);
  `chain::regtest_never_retargets_within_alpha_scope`.
- **`MAINNET-PREREQUISITE`:** `Settler.challengeBits` still assumes constant
  difficulty (valid for regtest / within one mainnet period). Full 2016-block
  retarget on-chain is required before mainnet — implemented in the Rust
  reference, marked in the contract.

### T4 — Honesty of "unique address per order"  [docs]
- **Changed:** `fraud.rs` doc now states the payment→order mapping is enforced
  on-chain by `Settler.scriptUsed`, while the cryptographic address↔`orderId`
  binding is v1.1 debt. Added `TODO(v1.1)` on `OrderParams::script_pubkey` and
  aligned the `README.md` trust section.

### Suite
`cargo fmt` + `cargo clippy --workspace --all-targets -D warnings` clean;
**64 Rust tests** + **31 Foundry tests** green; the end-to-end harness passes
all four scenarios against a real anvil EVM. Vectors regenerated from the oracle
(`cargo run -p keystone-verifier --example gen_vectors > contracts/test/vectors.json`).
