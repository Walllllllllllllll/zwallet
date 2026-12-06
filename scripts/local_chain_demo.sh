#!/usr/bin/env bash
# End-to-end broadcast demo against a local Anvil chain.
# No faucet, no real funds, no network. Requires anvil (Foundry).
#
#   scripts/local_chain_demo.sh [/path/to/anvil]
#
# It creates a temporary vault, funds the sender via anvil_setBalance,
# signs through the external signer over a Unix socket, broadcasts, and
# prints balances before/after. The temporary vault is deleted on exit.
set -euo pipefail
cd "$(dirname "$0")/.."

ANVIL="${1:-${ANVIL_BIN:-}}"
if [ -z "$ANVIL" ]; then
  ANVIL="$(command -v anvil || true)"
fi
if [ -z "$ANVIL" ] || [ ! -x "$ANVIL" ]; then
  echo "需要 anvil（Foundry）。安装后重试，或传入路径：scripts/local_chain_demo.sh /path/to/anvil" >&2
  exit 1
fi

TMP="$(mktemp -d)"
PASSWORD="anvil test password"
ANVIL_PID=""
SIGNER_PID=""
cleanup() {
  if [ -n "$SIGNER_PID" ]; then kill "$SIGNER_PID" 2>/dev/null || true; fi
  if [ -n "$ANVIL_PID" ]; then kill "$ANVIL_PID" 2>/dev/null || true; fi
  wait 2>/dev/null || true
  rm -rf "$TMP"
}
trap cleanup EXIT

"$ANVIL" --chain-id 31337 --host 127.0.0.1 --port 8545 >"$TMP/anvil.log" 2>&1 &
ANVIL_PID=$!
for _ in $(seq 1 100); do
  curl -s -m 1 -X POST -H 'Content-Type: application/json' \
    --data '{"jsonrpc":"2.0","id":1,"method":"eth_chainId","params":[]}' \
    http://127.0.0.1:8545 >/dev/null 2>&1 && break
  sleep 0.1
done

# Temporary wallet (deleted on exit; never reuse these addresses for real funds).
printf '%s\n' "$PASSWORD" | python3 -m zwallet init --vault "$TMP/wallet.json" \
  --backup "$TMP/seed.txt" --password-stdin >/dev/null
ADDR0="$(printf '%s\n' "$PASSWORD" | python3 -m zwallet derive --vault "$TMP/wallet.json" \
  --password-stdin | sed -n 's/^address: //p')"
ADDR1="$(printf '%s\n' "$PASSWORD" | python3 -m zwallet derive --vault "$TMP/wallet.json" \
  --path "m/44'/60'/0'/0/1" --password-stdin | sed -n 's/^address: //p')"

curl -s -X POST -H 'Content-Type: application/json' \
  --data "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"anvil_setBalance\",\"params\":[\"$ADDR0\",\"0xde0b6b3a7640000\"]}" \
  http://127.0.0.1:8545 >/dev/null

printf '%s\n' "$PASSWORD" | python3 -m zwallet signer serve --vault "$TMP/wallet.json" \
  --socket "$TMP/signer.sock" --idle-timeout 120 --password-stdin 2>"$TMP/signer.log" &
SIGNER_PID=$!
for _ in $(seq 1 100); do [ -S "$TMP/signer.sock" ] && break; sleep 0.1; done
sleep 0.3

echo "sender:   $ADDR0"
echo "receiver: $ADDR1"
python3 -m zwallet balance --address "$ADDR0" --rpc http://127.0.0.1:8545

python3 -m zwallet send --signer-socket "$TMP/signer.sock" \
  --rpc http://127.0.0.1:8545 --chain-id 31337 \
  --to "$ADDR1" --value 0.01 --yes

echo "--- balances after ---"
python3 -m zwallet balance --address "$ADDR0" --rpc http://127.0.0.1:8545
python3 -m zwallet balance --address "$ADDR1" --rpc http://127.0.0.1:8545
