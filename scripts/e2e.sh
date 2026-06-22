#!/usr/bin/env bash
# Keystone end-to-end: boots a local anvil, runs the reference solver/watcher
# against the real compiled contracts through the happy path and three negative
# paths, then tears anvil down cleanly.
#
# Usage: scripts/e2e.sh
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

PORT="${ANVIL_PORT:-8545}"
RPC="http://127.0.0.1:${PORT}"

echo "[e2e] building contracts and harness..."
( cd contracts && forge build >/dev/null )
cargo build -q -p keystone-harness

echo "[e2e] starting anvil on :${PORT}..."
anvil --silent --port "${PORT}" >/tmp/keystone-anvil.log 2>&1 &
ANVIL_PID=$!
# Reap anvil on exit, however we exit (the unreaped background job otherwise
# leaves a lingering listener).
cleanup() { kill -9 "${ANVIL_PID}" 2>/dev/null || true; wait "${ANVIL_PID}" 2>/dev/null || true; }
trap cleanup EXIT

for _ in $(seq 1 40); do
  cast block-number --rpc-url "${RPC}" >/dev/null 2>&1 && break
  sleep 0.3
done

./target/debug/keystone-e2e
