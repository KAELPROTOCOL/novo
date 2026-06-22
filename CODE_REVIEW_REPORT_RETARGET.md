# Code Review — `feat/onchain-retarget`

Correctness-focused review of the on-chain difficulty retarget (closes the last
PR1 `MAINNET-PREREQUISITE`). Scope = the oracle property on the difficulty rule:
for the same `ProofPackage`, `challengeBits` (Solidity) must reach the same
verdict as the Rust reference's retarget. Diffs are
`git diff fix/pr1-review..feat/onchain-retarget` of the relevant hunk.

---

## 1. `toCompact` ≡ `u256::to_compact` (byte-exact)

```solidity
function toCompact(uint256 target) internal pure returns (uint32) {
    if (target == 0) return 0;
    uint256 size = (_bitLength(target) + 7) / 8;
    uint256 compact = (size <= 3) ? (target << (8 * (3 - size))) : (target >> (8 * (size - 3)));
    if (compact & 0x00800000 != 0) { compact >>= 8; size += 1; }   // top-bit adjustment
    return uint32(compact | (size << 24));
}
```
Rust `u256::to_compact`: `size = bit_length.div_ceil(8)`; `compact = size<=3 ?
low<<(8*(3-size)) : (val>>(8*(size-3)))`; same `if compact & 0x00800000 { >>=8;
size+=1 }`; `compact | (size<<24)`.

**Why correct:** `(_bitLength+7)/8` ≡ `bit_length.div_ceil(8)`; the `size<=3`
split, the shift amounts, the **top-mantissa-bit adjustment** (shift one byte
up, bump size), and the final `compact | size<<24` are line-for-line the same.
Proven on real values in `test/BtcMath.t.sol`: `0x1d00ffff`, `0x1b04864c`,
`0x17009d2a` round-trip identically.

---

## 2. `nextTarget` ≡ `chain::calculate_next_target`

```solidity
uint256 lo = timespan / 4;  uint256 hi = uint256(timespan) * 4;
uint256 clamped = actualTimespan < lo ? lo : (actualTimespan > hi ? hi : actualTimespan);
uint256 next;
if (clamped != 0 && oldTarget > type(uint256).max / clamped) {
    next = powLimit;                       // overflow ⇒ Rust saturates to MAX ⇒ cap = powLimit
} else {
    next = (oldTarget * clamped) / timespan;
    if (next > powLimit) next = powLimit;
}
```
Rust: `clamped = actual.clamp(timespan/4, timespan*4)`; `next =
old.mul_u64(clamped).div_u64(timespan)` (where `mul_u64` saturates to `U256::MAX`
on >256-bit overflow); `if next > pow_limit { next = pow_limit }`.

**Why correct:** identical **clamp → scale → cap** order. For valid targets
(≤ 2^224) and `clamped ≤ timespan*4 ≈ 2^23` the product is < 2^247 — no overflow,
so the normal branch runs. The overflow branch reproduces Rust's outcome: a
saturated `MAX/timespan` (~2^235) always exceeds `powLimit`, so the cap pulls it
to `powLimit` — which the Solidity branch yields directly. Same result.

---

## 3. `_expectedBits` ≡ `Walker::expected_bits` (the subtle part)

```solidity
if (p.noRetargeting) return ctx.cpBits;
uint256 height = ctx.cpHeight + 1 + i;
uint32 oldBits = (i == 0) ? ctx.cpBits : _bits(_header(pkg, l, i - 1));
if (height % p.retargetInterval != 0) return oldBits;          // mid-period: unchanged
uint32 lastTime  = (i == 0) ? ctx.cpTime : _time(_header(pkg, l, i - 1));   // block H-1
uint256 startHeight = height - p.retargetInterval;                          // block H-2016
uint32 startTime;
if (startHeight <= ctx.cpHeight) startTime = ctx.cpEpochStart;             // ① first boundary
else startTime = _time(_header(pkg, l, startHeight - ctx.cpHeight - 1));   // ② later boundary
uint64 actual = uint64(lastTime) - uint64(startTime);
return toCompact(nextTarget(targetFromBits(oldBits), actual, p.powTargetTimespan, p.powLimit));
```
Rust `Walker::expected_bits`: at `height % interval == 0`, `old_target =
from_compact(prev_bits)`, `actual = prev_time - epoch_start_time`,
`to_compact(calculate_next_target(...))`; otherwise `prev_bits`.

**Why correct — the `startTime` mapping is the crux.** In Rust the Walker tracks
`epoch_start_time`, set to a block's time whenever it connects a block at a
boundary height; so at the boundary `H`, `epoch_start_time` is the time of the
block at `H - interval` (the start of the period that is ending). The contract
reconstructs that same value statically:
- `prev_bits`/`prev_time` ⇒ `oldBits`/`lastTime` = predecessor (checkpoint for
  `i==0`). ✔
- **①** First boundary after the checkpoint: `H - interval ≤ cpHeight`, so the
  period start is at/before the checkpoint and is carried as the scalar
  `cpEpochStart` (the checkpoint's `epochStartTime`). This is exactly what the
  Walker was seeded with. ✔
- **②** A later boundary (package spans a full period): `H - interval > cpHeight`,
  so that start block is itself in the package at index
  `startHeight - cpHeight - 1`, and the Walker had set `epoch_start_time` to its
  time when it crossed it. Same value. ✔

`actual = lastTime - startTime` deliberately keeps Bitcoin's off-by-one (the span
covers 2015 intervals, not 2016) — **not "fixed"**, matching `chain.rs`.

`challengeBits` feeds this from the registry checkpoint + the Settler's network
params (`noRetargeting`, `powLimit`, `powTargetTimespan`, `retargetInterval`,
constructor immutables). The `MAINNET-PREREQUISITE` comment is removed.

---

## 4. Mainnet vectors — oracle-bootstrapped

`gen_vectors` builds a `mainnet` section: checkpoint at height **2015**, a few
blocks before the 2016 boundary, with `epochStartTime` = the **real genesis
time** (the start of the period ending at 2016) and 11 real `recentTimestamps`;
the payment is block 2016's single coinbase. The package carries only headers
2016–2018 — the deep period-start enters as a checkpoint **scalar**, so no
2016-header package is needed.

Two cases, **asserted by the oracle before serialization** (in `gen_vectors`):
- `valid_retarget` — boundary header carries the real (retargeted) bits ⇒
  `verify_claim(Params::mainnet(), …) == Ok`.
- `forged_retarget_bits` — boundary bits set to `0x1d00fffe` ⇒
  `Err(Chain(WrongBits))`.

If the embedded header data were wrong, these asserts would fail at generation
time — the data is validated *through the reference*, not trusted from outside.

---

## 5. Tests proving it (both sides, same bytes)

- `contracts/test/BtcMath.t.sol` — `toCompact`/`nextTarget` parity on real values
  (round-trips, the block-2016 clamp, on-target, faster-blocks).
- `contracts/test/Differential.t.sol` — a mainnet-configured `Settler`
  (`noRetargeting = false`, mainnet `powLimit`): `test_validRetarget_finalizes`
  (survives `challengeBits`, finalizes) and `test_forgedRetargetBits_defeated`
  (defeated by `challengeBits` at the boundary index).
- `crates/verifier/tests/real_chain.rs::mainnet_retarget_claim_valid_and_forged`
  — the Rust side of the same differential on real headers.

Suite: **65 Rust tests + 37 Foundry tests** green; `clippy -D warnings` clean;
the e2e harness stays on regtest and green.

---

## DIVERGÊNCIAS CONHECIDAS E DÍVIDAS (sem maquiar)

1. **Off-by-one is intentional.** `actual = lastTime - startTime` spans 2015
   intervals, not 2016 — Bitcoin's historical bug, reproduced on purpose on both
   sides. Do **not** "fix" it; it would diverge from consensus.

2. **`actual` underflows if `lastTime < startTime`.** Solidity `uint64`
   subtraction reverts on underflow; Rust `u64` would wrap/panic. For real chains
   `lastTime > startTime`, and the forged vector only mutates *bits* (times stay
   real), so this never triggers in scope. A package with inconsistent
   timestamps would, however, make `challengeBits` *revert* instead of returning
   a verdict — such a package is still defeatable via the timestamp/linkage
   challenges, but this asymmetry is worth noting.

3. **Network params are trusted deployment config.** `noRetargeting`, `powLimit`,
   `powTargetTimespan`, `retargetInterval` are Settler constructor immutables.
   Wrong values (e.g. a mainnet Settler deployed with regtest params) would make
   the on-chain verdict diverge from the reference. Mirrors Rust's `Params`,
   which is likewise chosen by the caller.

4. **Still regtest-only at runtime.** The e2e harness and all non-retarget
   vectors run on regtest (`no_retargeting`). Mainnet retarget is exercised only
   by the static differential vectors above, not by an end-to-end run.

5. **Remaining mainnet blockers (unchanged, operational).** Production parameter
   calibration, external cryptographer audit, and the v1.1 P2TR/BIP86
   address↔order binding (`OrderParams` TODO) — none are consensus-parsing gaps
   anymore.
