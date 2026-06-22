# Code Review — `fix/pr1-review`

Correctness-focused review. Scope = the oracle property: for the same
`ProofPackage`, the Rust reference (`crates/verifier`) and the Solidity
contracts must reach the same verdict. Diffs are `git diff main..fix/pr1-review`
of the relevant hunk. No generic summary; only what affects correctness.

---

## 1. MERKLE — odd-node + depth guard, both sides

### Rust — `crates/verifier/src/merkle.rs` (`compute_root`)

```rust
pub fn compute_root(&self, txid: Hash256) -> Result<Hash256, MerkleError> {
    if self.tx_index >= self.total_transactions {
        return Err(MerkleError::IndexOutOfRange { index: self.tx_index, tx_count: self.total_transactions });
    }
    let expected = depth_for(self.total_transactions);
    if self.siblings.len() != expected {
        return Err(MerkleError::BadShape { tx_count: self.total_transactions, expected, got: self.siblings.len() });
    }
    let mut node = txid;
    let mut index = self.tx_index as u64;
    let mut width = self.total_transactions as u64;
    for sibling in &self.siblings {
        let last_of_odd_level = index == width - 1 && width % 2 == 1;
        if last_of_odd_level && *sibling != node {
            return Err(MerkleError::ForgedDuplicate);
        }
        node = if index & 1 == 0 { merkle_parent(&node, sibling) } else { merkle_parent(sibling, &node) };
        index >>= 1;
        width = width.div_ceil(2);
    }
    Ok(node)
}
// fn depth_for(mut n): while n>1 { n = n.div_ceil(2); d+=1 }
```

### Solidity — `contracts/src/BtcProofLib.sol` (`merkleFraud`)

```solidity
if (l.merkleIndex >= l.totalTransactions) return true;
if (l.numSiblings != _depthFor(l.totalTransactions)) return true;
bytes32 node = dsha256(pkg[l.txOff:l.txOff + l.txLen]); // txid
uint256 idx = l.merkleIndex;
uint256 width = l.totalTransactions;
for (uint256 k = 0; k < l.numSiblings; k++) {
    bytes32 sib = _bytes32(pkg, l.sibOff + k * 32);
    bool lastOfOdd = (idx == width - 1) && (width % 2 == 1);
    if (lastOfOdd && sib != node) return true;
    node = (idx & 1 == 0) ? _hashPair(node, sib) : _hashPair(sib, node);
    idx >>= 1;
    width = (width + 1) / 2;
}
return node != root;
// _depthFor(n): while (n>1) { n = (n+1)/2; d++ }
```

**Logic is identical, confirmed term by term:**
- **Depth:** `n.div_ceil(2)` (Rust) ≡ `(n+1)/2` (Solidity) for `n ≥ 1`; same loop, same count. ✔
- **Odd-node rule:** both compute `last_of_odd = (index == width-1) && (width % 2 == 1)` and require `sibling == node` in that case, else fail. Byte-identical predicate and reaction. ✔
- **Direction:** `index & 1 == 0` ⇒ node is left in both; `merkle_parent(a,b)=sha256d(a‖b)` and `_hashPair(a,b)=sha256(sha256(a‖b))` are the same function. ✔
- **Width update:** `div_ceil(2)` ≡ `(width+1)/2`. ✔

**Behavioral difference (not a verdict difference):** Rust returns *typed* errors
(`IndexOutOfRange` / `BadShape` / `ForgedDuplicate` / `RootMismatch`); the
contract collapses all of them into `merkleFraud == true`. The boolean verdict
("is this Merkle proof fraudulent?") is the same in every case — the contract
just doesn't distinguish *why*, which is correct for a single-shot challenge.

---

## 2. TX CANONICITY — `crates/verifier/src/fraud.rs`

```diff
-    // 4. The payment transaction must be committed in that block.
+    // 4. ... canonical: the legacy (witness-stripped) serialization ...
     let tx = package.payment_tx()?;
+    if tx.has_witness || tx.serialize_legacy() != package.tx_bytes {
+        return Err(Fraud::NonCanonicalTx);
+    }
+
+    // 5. ... Merkle leaf is sha256d(tx_bytes) == contract's dsha256(txBytes) ...
     let payment_header = &package.headers[package.payment_block_index as usize];
     package
         .merkle
-        .verify(tx.txid(), payment_header.merkle_root)?;
+        .verify(package.payment_txid(), payment_header.merkle_root)?;
```
with `payment_txid(&self) -> Hash256 { sha256d(&self.tx_bytes) }`.

**Why correct:** the Merkle leaf is now `sha256d(tx_bytes)` — byte-identical to
the contract's `dsha256(pkg[txOff:txOff+txLen])`. The old `tx.txid()` re-derived
the id from a *re-serialized* parse, which for SegWit-wire input differed from
what the contract hashes; that gap is closed. The canonicity gate
(`has_witness` OR `serialize_legacy() != tx_bytes`) guarantees the two sides
hash the same bytes before the leaf is ever used.

**Evaluation order (verified against the code):**
`verify_headers` (chain: linkage → bits → pow → MTP) → `payment_block_index`
range → `required_confirmations` → **tx-canonical (`NonCanonicalTx`)** → Merkle
inclusion → payment (`PaymentMissing`). Matches the required
chain → index → confs → tx-canonical → merkle → payment. ✔

---

## 3. MTP ON-CHAIN — `BtcProofLib.timestampFraud` vs Rust `median_time_past`

### Solidity
```solidity
uint32[11] memory window;
for (uint256 j = 0; j < 11; j++) {
    if (i + j <= 10) window[j] = recents[i + j];          // checkpoint recents
    else            window[j] = _time(_header(pkg, l, i + j - 11)); // package headers
}
uint32 mtp = _median11(window);            // insertion sort, returns v[5]
return _time(_header(pkg, l, i)) <= mtp;
```

### Rust (`chain.rs`)
`recent` is seeded with `checkpoint.recent_timestamps` (trimmed to the last 11,
oldest-first). For each header, `mtp = median_time_past(&recent)` is computed
*before* the check and *before* pushing this header's time;
`median_time_past` sorts and returns `sorted[len/2] = sorted[5]` for 11 entries;
`header.time <= mtp ⇒ TimeTooOld`.

**Exact window mapping — proof of equivalence.** Let the checkpoint be at height
`H` (`recents[k]` = timestamp at height `H-10+k`, so `recents[10]=H`). Package
header `m` is at height `H+1+m`. For header `i`, both implementations use the 11
timestamps at heights `H+i-10 .. H+i`:

- **Small `i`** (`i+j ≤ 10`): the contract reads `recents[i+j]`, i.e. height
  `H-10+(i+j) = H+i+j-10`. ✔ pulled from the checkpoint.
- **Large `i`** (`i+j > 10`): the contract reads header `i+j-11`, i.e. height
  `H+1+(i+j-11) = H+i+j-10`. ✔ pulled from the package.

Either branch yields height `H+i+j-10` for `j = 0..10`, i.e. exactly
`H+i-10 .. H+i`, ascending — the same set, in the same order, the Rust sliding
window holds before processing header `i`. Median index `5` on both sides; the
comparison `time <= mtp` is identical. **Equivalent.** ✔

**Caveats (honest):**
- The contract assumes **exactly 11** recents (`uint32[11]`). Rust tolerates
  fewer (genesis-adjacent), but every checkpoint we register supplies 11, so in
  scope they agree. A checkpoint configured with `< 11` meaningful values (zero
  padding) would feed zeros on both sides — a checkpoint-config concern, not a
  divergence between the two verifiers.
- `timestampFraud` presumes the package headers are contiguous from `H+1` (that
  is what makes height→index arithmetic valid). Contiguity is established by the
  linkage rule, which `timestampFraud` does **not** re-verify; a non-contiguous
  package is independently defeatable via `challengeLinkage`. This matches the
  per-challenge "one positive inconsistency" model.

---

## 4. PACKAGE LAYOUT — `total_transactions` offset parity

### Rust `package.rs` (encode / decode)
```diff
 out.extend_from_slice(&self.merkle.tx_index.to_be_bytes());
+out.extend_from_slice(&self.merkle.total_transactions.to_be_bytes());
 out.extend_from_slice(&(self.merkle.siblings.len() as u32).to_be_bytes());
---
 let merkle_tx_index = read_u32_be(&mut r)?;
+let total_transactions = read_u32_be(&mut r)?;
 let num_siblings = read_u32_be(&mut r)?;
 ...
 r.expect_eof()?;   // rejects trailing bytes
```

### Solidity `BtcProofLib.locate`
```solidity
l.merkleIndex = _u32(pkg, o);        o += 4;
l.totalTransactions = _u32(pkg, o);  o += 4;   // same slot as Rust
l.numSiblings = _u32(pkg, o);        o += 4;
l.sibOff = o; o += l.numSiblings * 32;
if (o != pkg.length) revert MalformedPackage();  // rejects trailing bytes
```

**Why correct:** in both encoders the field sits **immediately after
`merkle_tx_index` and immediately before `num_siblings`**, as a big-endian
`u32`. Decode order matches encode order on both sides, so an identical byte
stream parses to the same fields, and `keccak256(package)` (the on-chain
commitment) is computed over the same bytes the Rust side commits to. Both
reject trailing bytes (`expect_eof` / `o != pkg.length`), so there is no
malleability slack in the commitment.

---

## 5. COMPLETENESS — every live fraud has an on-chain challenge

### Test body — `crates/watcher/src/lib.rs`
```rust
fn every_live_fraud_has_a_concrete_onchain_challenge() {
    let (params, order, blocks) = setup(6);
    let base = build_package(&blocks, &scan_for_payment(&blocks, &SCRIPT, AMOUNT).unwrap());
    // pow:        headers[2].nonce ^= !0            => Challenge::Pow(2)
    // linkage:    headers[1].prev = ZERO; remine    => Challenge::Linkage(1)
    // bits:       headers[1].bits = 0x207ffffe      => Challenge::Bits(1)
    // timestamp:  headers[5].time = anchor-6000     => Challenge::Timestamp(5)
    // merkle:     siblings[0] = ZERO                => Challenge::Merkle
    // non-canon:  tx_bytes = segwit_wire(...)       => Challenge::Merkle
    // confs:      setup(3) (short chain)            => Challenge::Confirmations
    // payment:    pays a different script           => Challenge::Payment
}
```
(Each line is an `assert_eq!` in the test; all pass.)

### Fraud → on-chain challenge map

| Rust `Fraud` variant            | On-chain challenge          | Notes |
|---------------------------------|-----------------------------|-------|
| `Chain(Header{..})` (PoW)       | `challengePow`              | ✔ |
| `Chain(BadLinkage{..})`         | `challengeLinkage`          | ✔ |
| `Chain(WrongBits{..})`          | `challengeBits`             | ✔ **only within one difficulty period** — see below |
| `Chain(TimeTooOld{..})`         | `challengeTimestamp`        | ✔ (new in this PR) |
| `InsufficientConfirmations`     | `challengeConfirmations`    | ✔ |
| `MerkleInvalid(..)`             | `challengeMerkle`           | ✔ (incl. `BadShape`, `ForgedDuplicate`) |
| `NonCanonicalTx`                | `challengeMerkle`           | ✔ wire bytes hash to wtxid ≠ root; Rust rejects one step earlier |
| `PaymentMissing`                | `challengePayment`          | ✔ |
| `PaymentBlockIndexOutOfRange`   | — (rejected at `claim`)     | `Settler.claim` runs `locate()`; malformed package can't be claimed |
| `MalformedTx`                   | `challengeMerkle` / claim   | garbage tx_bytes ⇒ wrong txid ⇒ Merkle; structurally broken ⇒ rejected at claim |

**No on-chain challenge (explicitly):** the **mainnet retarget**. `challengeBits`
compares against the checkpoint's constant `bits`, which is correct only for
regtest (`no_retargeting`) and within a single mainnet difficulty period. A
mainnet package with an incorrect 2016-block retarget that still matches the
checkpoint bits would be caught by the **Rust reference** (`WrongBits`) but
**not** by `challengeBits`. This is the one place the oracle property does not
hold on mainnet, and it is marked `MAINNET-PREREQUISITE` in
`Settler.challengeBits`. In-scope (regtest) it never triggers — asserted by
`chain::regtest_never_retargets_within_alpha_scope`.

---

## DIVERGÊNCIAS CONHECIDAS E DÍVIDAS (sem maquiar)

1. **MAINNET-PREREQUISITE — retarget on-chain.** `challengeBits` assumes constant
   difficulty. On mainnet, across a 2016-block boundary, Rust enforces the full
   retarget and the contract does not — a genuine Rust↔Solidity verdict
   divergence that exists *only* on mainnet. Regtest is `no_retargeting`, so the
   alpha, the differential vectors, and the harness never exercise it. Must be
   implemented and differentially tested before mainnet value.

2. **MTP assumes exactly 11 recents.** The contract's `timestampFraud` is
   hard-wired to `uint32[11]`; the Rust reference tolerates `< 11`. Equivalent
   for every checkpoint we register (all supply 11). A short/zero-padded
   checkpoint is a configuration hazard, not handled specially.

3. **`timestampFraud` / fraud tests don't re-verify chain validity.** Each
   challenge proves exactly one inconsistency and trusts that other defects are
   defeatable by their own challenges (e.g. a non-contiguous chain via
   `challengeLinkage`). Correct under the single-positive-inconsistency model,
   but it means no single challenge is self-contained proof of overall validity.

4. **TODO(v1.1) — address↔order cryptographic binding.** "Unique address per
   order" is enforced only by `Settler.scriptUsed` (no reuse). The P2TR/BIP86
   derivation tying `script_pubkey` to `orderId` is **not** implemented; v1
   trusts the solver to lock against a correctly derived address. No
   secp256k1/taproot in this slice.

5. **Verdict granularity differs by design.** The contract returns booleans;
   Rust returns typed errors. Same accept/reject decision, less on-chain detail.
   Not a correctness divergence, but reviewers diffing error reasons should know.

6. **Regtest-only execution surface.** All differential vectors and the e2e
   harness run on regtest (deterministic, `no_retargeting`, trivial PoW target).
   Real-mainnet coverage in the reference is limited to static fixtures (the
   2016 retarget chain segment, block 170 Merkle, one real SegWit txid). No
   mainnet end-to-end.
