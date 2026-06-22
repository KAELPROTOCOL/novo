//! Keystone end-to-end harness.
//!
//! One command (`cargo run -p keystone-harness`) that exercises the whole v1
//! slice against a *real* EVM: it boots anvil, deploys the actual compiled
//! contracts, builds a deterministic regtest Bitcoin chain in-process, and then
//! drives the reference solver and watcher through four scenarios — the happy
//! path plus the three negative paths the design promises:
//!
//!   A. Happy path: lock -> BTC payment -> watcher claims -> window passes ->
//!      asset releases to the beneficiary.
//!   B. False claim: a short (under-confirmed) claim is detected by the honest
//!      challenger and defeated; the bond goes to the challenger and the order
//!      reopens.
//!   C. Expired order: no valid claim ever lands; after expiry the solver
//!      reclaims the locked asset.
//!   D. Insufficient payment: a claim backed by an underpaying transaction is
//!      rejected via the payment challenge.
//!
//! The Bitcoin side is the deterministic regtest builder (not bitcoind), in the
//! same spirit as the design doc's choice of regtest for a controlled cycle.

use std::process::{Child, Command};

use keystone_verifier::builder::{coinbase, mine_block, payment_tx};
use keystone_verifier::chain::Checkpoint;
use keystone_verifier::hash::keccak256;
use keystone_verifier::params::Params;
use keystone_verifier::Hash256;
use keystone_watcher::{assess_claim, build_package, scan_for_payment, Challenge, ScannedBlock};

// --- anvil dev accounts (mnemonic "test test ... junk") --------------------
const OP_KEY: &str = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";
const SOLVER_KEY: &str = "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d";
const CLAIMER_KEY: &str = "0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a";
const CHALLENGER_KEY: &str = "0x7c852118294e51e653712a81e05800f419141751be58f605c371e15141b007a6";
const CHALLENGER_ADDR: &str = "0x90F79bf6EB2c4f870365E785982E1f101E93b906";
const SOLVER_ADDR: &str = "0x70997970C51812dc3A010C7d01b50e0d17dc79C8";
const BENEFICIARY: &str = "0x15d34AAf54267DB7D7c367839AAf71A00a2C6A65";
const OWNER: &str = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266";

const RPC: &str = "http://127.0.0.1:8545";
const WINDOW_SECS: u64 = 100;
const ASSET_WEI: &str = "1000000000000000000"; // 1 ETH
const BOND_WEI: &str = "100000000000000000"; // 0.1 ETH
const ONE_ETH: u128 = 1_000_000_000_000_000_000;

fn fb(tool: &str) -> String {
    let home = std::env::var("HOME").expect("HOME");
    format!("{home}/.foundry/bin/{tool}")
}

fn contracts_dir() -> String {
    let base = env!("CARGO_MANIFEST_DIR");
    std::fs::canonicalize(format!("{base}/../../contracts"))
        .expect("contracts dir")
        .to_string_lossy()
        .into_owned()
}

/// Run a command, returning trimmed stdout; panic with stderr on failure.
fn run(mut cmd: Command, what: &str) -> String {
    let out = cmd.output().unwrap_or_else(|e| panic!("spawn {what}: {e}"));
    if !out.status.success() {
        panic!(
            "{what} failed:\n  stdout: {}\n  stderr: {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

/// RAII guard: if we spawned anvil, kill it on exit. If we attached to an
/// already-running node, leave it alone.
struct Anvil(Option<Child>);
impl Drop for Anvil {
    fn drop(&mut self) {
        if let Some(child) = self.0.as_mut() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn anvil_reachable() -> bool {
    let mut c = Command::new(fb("cast"));
    c.args(["block-number", "--rpc-url", RPC]);
    c.output().map(|o| o.status.success()).unwrap_or(false)
}

/// Attach to a running anvil if one is reachable (the recommended way to run
/// the harness — start `anvil` separately). Otherwise spawn our own.
// The spawned child is reaped by `Anvil`'s Drop impl (kill + wait), which the
// lint cannot see through.
#[allow(clippy::zombie_processes)]
fn start_anvil() -> Anvil {
    if anvil_reachable() {
        println!("[setup] attached to existing anvil at {RPC}");
        return Anvil(None);
    }
    let child = Command::new(fb("anvil"))
        .args(["--silent", "--port", "8545"])
        .spawn()
        .expect("start anvil");
    for _ in 0..50 {
        if anvil_reachable() {
            return Anvil(Some(child));
        }
        std::thread::sleep(std::time::Duration::from_millis(200));
    }
    panic!("anvil did not become ready");
}

fn forge_create(contract: &str, args: &[&str]) -> String {
    let mut cmd = Command::new(fb("forge"));
    cmd.current_dir(contracts_dir());
    cmd.args([
        "create",
        "--rpc-url",
        RPC,
        "--private-key",
        OP_KEY,
        "--broadcast",
        contract,
    ]);
    if !args.is_empty() {
        cmd.arg("--constructor-args");
        cmd.args(args);
    }
    let out = run(cmd, &format!("forge create {contract}"));
    out.lines()
        .find_map(|l| l.strip_prefix("Deployed to: "))
        .unwrap_or_else(|| panic!("no address in forge output:\n{out}"))
        .trim()
        .to_owned()
}

fn cast_send(key: &str, to: &str, sig: &str, args: &[String], value_wei: Option<&str>) {
    let mut cmd = Command::new(fb("cast"));
    cmd.args(["send", "--rpc-url", RPC, "--private-key", key]);
    if let Some(v) = value_wei {
        cmd.args(["--value", v]);
    }
    cmd.args([to, sig]);
    for a in args {
        cmd.arg(a);
    }
    run(cmd, &format!("cast send {sig}"));
}

fn cast_call(to: &str, sig: &str, args: &[String]) -> String {
    let mut cmd = Command::new(fb("cast"));
    cmd.args(["call", "--rpc-url", RPC, to, sig]);
    for a in args {
        cmd.arg(a);
    }
    run(cmd, &format!("cast call {sig}"))
}

fn cast_rpc(method: &str, params: &[&str]) {
    let mut cmd = Command::new(fb("cast"));
    cmd.args(["rpc", "--rpc-url", RPC, method]);
    cmd.args(params);
    run(cmd, &format!("cast rpc {method}"));
}

fn balance(addr: &str) -> u128 {
    let mut cmd = Command::new(fb("cast"));
    cmd.args(["balance", "--rpc-url", RPC, addr]);
    run(cmd, "cast balance").parse().expect("balance u128")
}

fn parse_u256_hex(s: &str) -> u128 {
    let s = s.trim().trim_start_matches("0x");
    let tail = &s[s.len().saturating_sub(32)..];
    u128::from_str_radix(tail, 16).unwrap_or(0)
}

fn hexpfx(bytes: &[u8]) -> String {
    format!("0x{}", hex::encode(bytes))
}

fn advance_time(secs: u64) {
    cast_rpc("evm_increaseTime", &[&secs.to_string()]);
    cast_rpc("evm_mine", &[]);
}

// --- Bitcoin regtest chain construction ------------------------------------

const ANCHOR_TIME: u32 = 1_700_000_000;

fn build_anchor(params: &Params) -> Checkpoint {
    let b = mine_block(
        params,
        Hash256::ZERO,
        &[coinbase(0, 0, vec![0x51])],
        ANCHOR_TIME,
    );
    Checkpoint {
        height: 100,
        block_hash: b.header.block_hash(),
        bits: params.pow_limit_bits,
        time: b.header.time,
        epoch_start_time: b.header.time,
        // 11 timestamps ending at the anchor, for median-time-past.
        recent_timestamps: (0..11).map(|i| b.header.time - 600 * (10 - i)).collect(),
    }
}

/// Build a `depth`-block chain on the anchor whose first block pays `value` to
/// `script`. Returns the watcher's view of the blocks.
fn build_chain(
    params: &Params,
    anchor: &Checkpoint,
    script: &[u8],
    value: u64,
    depth: u32,
) -> Vec<ScannedBlock> {
    let cb = coinbase(1, 50_0000_0000, vec![0x6a]);
    let pay = payment_tx(cb.txid(), 0, script.to_vec(), value);
    let b0 = mine_block(
        params,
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
        let b = mine_block(params, prev, std::slice::from_ref(&cbn), t);
        prev = b.header.block_hash();
        blocks.push(ScannedBlock {
            header: b.header,
            txs: vec![cbn],
        });
    }
    blocks
}

// --- harness state ----------------------------------------------------------

struct Ctx {
    settler: String,
    cp_id: String,
    params: Params,
    anchor: Checkpoint,
    next_order: u64,
    min_sats: u64,
    confs: u32,
}

impl Ctx {
    fn open_order(&mut self, script: &[u8], expiry: u64) -> u64 {
        let id = self.next_order;
        self.next_order += 1;
        let args = vec![
            BENEFICIARY.to_string(),
            self.cp_id.clone(),
            hexpfx(script),
            self.min_sats.to_string(),
            self.confs.to_string(),
            expiry.to_string(),
            BOND_WEI.to_string(),
        ];
        cast_send(
            SOLVER_KEY,
            &self.settler,
            "openOrder(address,bytes32,bytes,uint64,uint32,uint64,uint256)",
            &args,
            Some(ASSET_WEI),
        );
        id
    }

    fn claim(&self, key: &str, id: u64, package: &[u8]) {
        cast_send(
            key,
            &self.settler,
            "claim(uint256,bytes)",
            &[id.to_string(), hexpfx(package)],
            Some(BOND_WEI),
        );
    }

    fn status(&self, id: u64) -> u8 {
        parse_u256_hex(&cast_call(
            &self.settler,
            "statusOf(uint256)",
            &[id.to_string()],
        )) as u8
    }

    fn now(&self) -> u64 {
        let mut cmd = Command::new(fb("cast"));
        cmd.args(["block", "--rpc-url", RPC, "latest", "--field", "timestamp"]);
        run(cmd, "cast block timestamp").parse().unwrap()
    }

    fn order_params(&self, script: &[u8]) -> keystone_verifier::OrderParams {
        keystone_verifier::OrderParams {
            anchor: self.anchor.clone(),
            script_pubkey: script.to_vec(),
            min_amount: self.min_sats,
            required_confirmations: self.confs,
        }
    }
}

// Settler.Status enum values.
const ST_OPEN: u8 = 1;
const ST_FINALIZED: u8 = 3;
const ST_REFUNDED: u8 = 4;

fn check(cond: bool, msg: &str) {
    if cond {
        println!("    ok  {msg}");
    } else {
        eprintln!("    FAIL  {msg}");
        std::process::exit(1);
    }
}

fn main() {
    println!("Keystone end-to-end harness (regtest BTC + anvil L2)\n");
    let _anvil = start_anvil();
    println!("[setup] anvil up; deploying contracts...");

    let registry = forge_create("src/CheckpointRegistry.sol:CheckpointRegistry", &[OWNER]);
    // Regtest params: no retargeting (so challengeBits checks constant bits).
    let settler = forge_create(
        "src/Settler.sol:Settler",
        &[
            registry.as_str(),
            &WINDOW_SECS.to_string(),
            "true",
            "0",
            "1209600",
            "2016",
        ],
    );
    println!("[setup] registry={registry}  settler={settler}");

    let params = Params::regtest();
    let anchor = build_anchor(&params);
    let cp_id = hexpfx(&keccak256(b"keystone-regtest-anchor"));

    let recents = anchor
        .recent_timestamps
        .iter()
        .map(|t| t.to_string())
        .collect::<Vec<_>>()
        .join(",");
    cast_send(
        OP_KEY,
        &registry,
        "setCheckpoint(bytes32,uint32,bytes32,uint32,uint32,uint32,uint32[11])",
        &[
            cp_id.clone(),
            anchor.height.to_string(),
            hexpfx(&anchor.block_hash.0),
            anchor.bits.to_string(),
            anchor.time.to_string(),
            anchor.epoch_start_time.to_string(),
            format!("[{recents}]"),
        ],
        None,
    );
    println!(
        "[setup] checkpoint registered at height {}\n",
        anchor.height
    );

    let mut ctx = Ctx {
        settler,
        cp_id,
        params,
        anchor,
        next_order: 0,
        min_sats: 250_000,
        confs: 6,
    };

    scenario_happy(&mut ctx);
    scenario_false_claim(&mut ctx);
    scenario_expired_refund(&mut ctx);
    scenario_insufficient_payment(&mut ctx);

    println!("\nALL SCENARIOS PASSED");
}

fn scenario_happy(ctx: &mut Ctx) {
    println!("[A] Happy path -- honest payment settles");
    let script = keystone_solver::unique_script(b"order-happy");
    let expiry = ctx.now() + 86_400;
    let id = ctx.open_order(&script, expiry);

    let blocks = build_chain(&ctx.params, &ctx.anchor, &script, 300_000, ctx.confs);
    let loc = scan_for_payment(&blocks, &script, ctx.min_sats).expect("watcher sees payment");
    let pkg = build_package(&blocks, &loc);
    let order = ctx.order_params(&script);
    check(
        assess_claim(&ctx.params, &order, &pkg).is_none(),
        "watcher: package is valid",
    );

    ctx.claim(CLAIMER_KEY, id, &pkg.encode());

    let before = balance(BENEFICIARY);
    advance_time(WINDOW_SECS + 5);
    cast_send(
        CLAIMER_KEY,
        &ctx.settler,
        "finalize(uint256)",
        &[id.to_string()],
        None,
    );
    let after = balance(BENEFICIARY);

    check(ctx.status(id) == ST_FINALIZED, "order finalized");
    check(
        after - before == ONE_ETH,
        "beneficiary received the locked asset",
    );
}

fn scenario_false_claim(ctx: &mut Ctx) {
    println!("[B] False claim -- under-confirmed, defeated by the challenger");
    let script = keystone_solver::unique_script(b"order-false");
    let expiry = ctx.now() + 86_400;
    let id = ctx.open_order(&script, expiry);

    // Only 3 confirmations, but the order requires 6.
    let blocks = build_chain(&ctx.params, &ctx.anchor, &script, 300_000, 3);
    let loc = scan_for_payment(&blocks, &script, ctx.min_sats).unwrap();
    let pkg = build_package(&blocks, &loc);
    let order = ctx.order_params(&script);

    ctx.claim(CLAIMER_KEY, id, &pkg.encode());

    let challenge = assess_claim(&ctx.params, &order, &pkg);
    check(
        challenge == Some(Challenge::Confirmations),
        "challenger: insufficient confirmations",
    );

    let bond_before = balance(CHALLENGER_ADDR);
    cast_send(
        CHALLENGER_KEY,
        &ctx.settler,
        "challengeConfirmations(uint256,bytes)",
        &[id.to_string(), hexpfx(&pkg.encode())],
        None,
    );
    let bond_after = balance(CHALLENGER_ADDR);

    check(ctx.status(id) == ST_OPEN, "claim defeated; order reopened");
    check(bond_after > bond_before, "bond awarded to challenger");
}

fn scenario_expired_refund(ctx: &mut Ctx) {
    println!("[C] Expired order -- solver reclaims the asset");
    let script = keystone_solver::unique_script(b"order-expire");
    let expiry = ctx.now() + 50;
    let id = ctx.open_order(&script, expiry);

    advance_time(100);
    let before = balance(SOLVER_ADDR);
    // Sent from the operator so gas does not muddy the solver balance check.
    cast_send(
        OP_KEY,
        &ctx.settler,
        "refundExpired(uint256)",
        &[id.to_string()],
        None,
    );
    let after = balance(SOLVER_ADDR);

    check(ctx.status(id) == ST_REFUNDED, "order refunded");
    check(
        after - before == ONE_ETH,
        "solver reclaimed the locked asset",
    );
}

fn scenario_insufficient_payment(ctx: &mut Ctx) {
    println!("[D] Insufficient payment -- claim rejected by the payment challenge");
    let script = keystone_solver::unique_script(b"order-short");
    let expiry = ctx.now() + 86_400;
    let id = ctx.open_order(&script, expiry);

    // Pays the right address but below the required amount.
    let blocks = build_chain(&ctx.params, &ctx.anchor, &script, 100_000, ctx.confs);
    let loc = scan_for_payment(&blocks, &script, 1).unwrap();
    let pkg = build_package(&blocks, &loc);
    let order = ctx.order_params(&script);

    ctx.claim(CLAIMER_KEY, id, &pkg.encode());

    let challenge = assess_claim(&ctx.params, &order, &pkg);
    check(
        challenge == Some(Challenge::Payment),
        "challenger: payment below minimum",
    );

    cast_send(
        CHALLENGER_KEY,
        &ctx.settler,
        "challengePayment(uint256,bytes,bytes)",
        &[id.to_string(), hexpfx(&pkg.encode()), hexpfx(&script)],
        None,
    );
    check(
        ctx.status(id) == ST_OPEN,
        "underpaying claim defeated; order reopened",
    );
}
