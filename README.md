# Keystone

A settlement module that lets a destination chain (an EVM L2) act on a **Bitcoin
payment** without custody and without a committee — by *verifying* the payment,
not by trusting someone to attest it.

This repository is the **first real slice** of the project the design narrative
describes: a reference Bitcoin verifier and the optimistic settlement contracts,
working end to end on a controlled chain. It deliberately stops where honest
detail stops. The succinct-proof (ZK) version, production parameters, and the
later modes are **not** implemented here, because — in the words of the design
doc — specifying them now "would be writing fiction." See
[Roadmap](#roadmap-what-is-deliberately-not-here-yet).

---

## What it does (v1, optimistic)

1. A **solver** locks an asset on the L2 and binds it to a *unique* Bitcoin
   address, an anchor checkpoint, an amount, a confirmation depth, and an expiry
   (`openOrder`).
2. Anyone (typically the payee) posts a bond and a **claim** asserting the BTC
   payment happened, committing to a proof package. The full package is emitted
   for off-chain watchers; only its hash is stored. **The claim is not verified
   on-chain** — that is the optimism (`claim`).
3. Within a **challenge window**, anyone may re-submit the package bytes and
   point at **one** concrete inconsistency. If proven, the claim is defeated,
   the bond is paid to the challenger, and the order reopens (`challenge*`).
4. If the window passes unchallenged, the asset releases to the beneficiary and
   the bond returns to the claimer (`finalize`). If the order instead expires
   unpaid, the solver reclaims the asset (`refundExpired`).

Because **each order maps to a unique address**, a genuine payment is uniquely
identified, so a fraudulent claim always exhibits a concrete, positive defect —
a header that fails its proof-of-work, a broken link, a Merkle proof that
doesn't reproduce the root, a payment that doesn't pay, or a chain too short to
be buried. The system never has to prove that something is *absent* from a
block, and there is no multi-round dispute game: each fraud is checkable in a
single transaction.

That one-to-one mapping is enforced **on-chain** by the Settler, which refuses
to reuse a `scriptPubKey` across orders (`scriptUsed`). The *cryptographic*
binding between the address and the order id (a P2TR/BIP86 derivation) is **not
yet implemented**: v1 trusts the solver to lock against an address it actually
derived for the order. That binding is tracked as **v1.1 debt** (no
secp256k1/taproot in this regtest-first slice).

---

## Trust model — read this before believing any word like "trustless"

**v1 is trust-minimized, NOT trustless.** It rests on three assumptions:

- an **honest checkpoint** (the manual anchor in `CheckpointRegistry`);
- **L2 liveness** — a challenge transaction can actually land within the window;
- **at least one honest challenger** watching.

The phrase **"no custody, no committee" holds in every phase.** The word
**"trustless" only applies from v2**, where a succinct proof of the Bitcoin
chain replaces the challenge window and removes all three assumptions above.

### L2 requirement (measurable, not a hope)

For real value, the chosen L2 must offer **forced inclusion via L1** — a path the
sequencer cannot censor — and the **challenge window must exceed the maximum
forced-inclusion delay**. L2s that don't offer this don't qualify. This is a
checkable requirement, not an aspiration.

### Accepted residual: the free-option problem

A user who can choose to pay or abort while watching the price holds a free
option. This is **not solved** by any proof and we don't pretend it is. In v1 it
is **contained and priced** — short windows, spread, whitelist, and a per-order
value cap — and revisited with premium mechanisms before the cap is raised.
Calling it "resolved" would be a lie; "a known, priced risk" is the truth.

---

## What is on-chain in v1 vs. reference-only

The Rust reference verifier (`crates/verifier`) is the **source of truth** and
implements the full rule set. The Solidity contract implements the
high-value fraud proofs that mirror it. Parity status today:

| Rule                          | Reference (Rust) | On-chain (Solidity) |
|-------------------------------|:----------------:|:-------------------:|
| Header proof-of-work          | ✅               | ✅ (`challengePow`) |
| Header linkage                | ✅               | ✅ (`challengeLinkage`) |
| Difficulty / `nBits`          | ✅ (full retarget) | ⚠️ fixed-target only (`challengeBits`) |
| Confirmation depth            | ✅               | ✅ (`challengeConfirmations`) |
| Merkle inclusion + shape (CVE-2012-2459) | ✅    | ✅ (`challengeMerkle`) |
| Transaction canonicity (legacy txid pre-image) | ✅ | ✅ (via `challengeMerkle`) |
| Payment amount + address      | ✅               | ✅ (`challengePayment`) |
| Median-time-past              | ✅               | ✅ (`challengeTimestamp`) |

**⚠️ is the one remaining deployment blocker for mainnet, stated plainly:** the
on-chain difficulty check enforces a fixed target (correct for regtest's
no-retargeting rule, and within a single mainnet difficulty period). The full
mainnet 2016-block retarget — already implemented in the Rust reference — must
be verified on-chain, and then differentially tested here, before any mainnet
value is at stake. It is intentionally out of this regtest-first slice and is
marked `MAINNET-PREREQUISITE` in `Settler.challengeBits`.

---

## Correctness discipline

The thread that runs through the whole project:

- The **reference verifier is the truth.** The contract is tested by
  *differential* comparison against it: vectors are generated **and
  self-validated** by the reference (`cargo run --example gen_vectors`), then the
  same bytes drive the on-chain verifier (`test/Differential.t.sol`). A
  divergence fails a test.
- The reference is in turn cross-checked against an **independent
  implementation** (`rust-bitcoin`) and against **real mainnet data**: a header
  chain crossing the height-2016 retarget boundary, and the Merkle root and
  inclusion proof of block 170 (the first BTC value transfer).
- **Fuzzing**: every parser is driven with arbitrary bytes and must return
  `Err`, never panic; length prefixes can't trigger giant allocations.

```
56 Rust tests + 25 Foundry tests, clippy-clean, all green.
```

---

## Layout

```
crates/
  verifier/   the reference verifier (the truth): hashes, U256 difficulty math,
              header chain (PoW, retarget, MTP), merkle, tx parsing, the proof
              package, and the fraud model. Plus a deterministic regtest builder.
  watcher/    scans for a payment and builds the package; the honest challenger
              that maps a detected fraud to the matching on-chain challenge.
  solver/     order construction + the unique-address-per-order invariant.
  harness/    end-to-end driver: anvil + real contracts + the reference agents.
contracts/
  src/        BtcProofLib (on-chain SPV), CheckpointRegistry, Settler.
  test/       differential, state-machine, and end-to-end scenario tests.
```

---

## Build & test

Prerequisites: Rust (stable) and Foundry.

```bash
# Rust reference, watcher, solver, harness
cargo test --workspace

# Regenerate the differential vectors from the reference (optional)
cargo run -p keystone-verifier --example gen_vectors

# Solidity contracts (differential + state machine + end-to-end)
cd contracts && forge test

# Full end-to-end against a real anvil EVM (happy path + 3 negative paths)
scripts/e2e.sh
```

---

## Roadmap (what is deliberately NOT here yet)

The design is explicit that the next slice of certainty comes from code running
against real data, not from more writing. Each phase below produces the detailed
spec for the next as its numbers appear.

- **The ZK gate.** Before any promise about v2: measure the cost — proving time,
  latency, on-chain verification cost — of proving Bitcoin's double-SHA-256
  proof-of-work inside a ZK system. The acceptance criteria are declared *before*
  measuring, and **"infeasible at the current horizon" is an allowed, honest
  conclusion**, not a failure. If SHA-256d proving is too expensive, the
  optimistic model remains the best available guarantee and the project says so.
- **v2 — trustless.** If the gate passes, a succinct proof replaces the challenge
  window: "here is a proof that the Bitcoin chain from the checkpoint to the tip
  is valid and contains this payment." No challenger, no window, no dependence on
  L2 non-censorship. For high value this is not optional.
- **Mode S.** Atomic swap with a counterparty (adaptor signatures over Taproot)
  as a second mode over the same engine.
- **UTXO / Mimblewimble** chains, where the RandomX proof-of-work is far more
  ZK-hostile than Bitcoin's SHA-256d — hence last.
- **Bitcoin covenants**, if they ever ship, would let Bitcoin verify the proof
  natively. Out of our control; not in the plan.

### Positioning

Keystone is **not** a symmetric "ERC-7683-compatible" system. ERC-7683 is
EVM-native and delegates verification to an external primitive; it does not solve
Bitcoin verification. Keystone fits *underneath* it: it provides the Bitcoin
settlement/verification module that intent systems invoke. The Bitcoin leg lives
outside the standard because the standard does not reach it.

---

## What "finished" really means

No protocol document covers the layer that only exists when the system meets the
world: real deployment, monitoring for suspicious claims, a reliable production
solver and watcher, an economy (bond sizes, window duration, per-order value cap)
calibrated from **testnet data, not guesses**, and — above all — an **external
audit by a human cryptographer** before any real value touches the system.
Nothing that moves real money crosses that door without it.

This repository takes you, with detail and tests, to the end of the first real
slice. The next slice of certainty does not come from more writing — it comes
from this code running against more real data.
```
SPDX-License-Identifier: MIT
```
