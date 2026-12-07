#!/bin/bash
# End-to-end demo of the post-quantum fork on a local single-validator cluster.
# Usage: demo.sh <dir with solana-test-validator and pq-wallet> <work dir without spaces> [extra validator flags]
# Pass --alpenglow as the extra flag to run Alpenglow consensus with Ax-signed votes
# instead of TowerBFT with Ed25519 vote transactions.
set -u
BIN="$1"; WORK="$2"; shift 2; EXTRA="$*"
# Ports: RPC on PQ_DEMO_PORT_BASE+899 (and +900 for websockets), faucet on +1900,
# gossip on +1, other services on +2..+30. Change the base if they are taken.
BASE="${PQ_DEMO_PORT_BASE:-38000}"
RPC_PORT=$((BASE + 899)); URL="http://127.0.0.1:$RPC_PORT"
W="$BIN/pq-wallet"
rm -rf "$WORK"; mkdir -p "$WORK"
# Never talk to somebody else's validator: stop if the RPC port already answers.
if curl -s -m 2 -o /dev/null "$URL"; then
  echo "port $RPC_PORT is already in use by another process; set PQ_DEMO_PORT_BASE to a free range"; exit 1
fi

echo "== 1. Falcon-512 keys; the address is the SHA-256 hash of the public key"
ALICE=$("$W" keygen "$WORK/alice.json"); BOB=$("$W" keygen "$WORK/bob.json")
echo "alice: $ALICE"; echo "bob:   $BOB"

echo "== 2. Start the forked validator, with alice funded at genesis"
"$BIN/solana-test-validator" $EXTRA --ledger "$WORK/ledger" --reset --quiet --mint "$ALICE" \
  --rpc-port $RPC_PORT --faucet-port $((BASE + 1900)) --gossip-port $((BASE + 1)) \
  --dynamic-port-range $((BASE + 2))-$((BASE + 30)) \
  > "$WORK/validator.out" 2>&1 &
VPID=$!
trap 'kill $VPID 2>/dev/null; wait $VPID 2>/dev/null' EXIT
for i in $(seq 1 120); do
  curl -s -m 2 -X POST -H 'content-type: application/json' "$URL" \
    -d '{"jsonrpc":"2.0","id":1,"method":"getHealth"}' 2>/dev/null | grep -q '"ok"' && break
  kill -0 $VPID 2>/dev/null || { echo "validator exited:"; tail -20 "$WORK/validator.out"; exit 1; }
  sleep 1
done
curl -s -X POST -H 'content-type: application/json' "$URL" -d '{"jsonrpc":"2.0","id":1,"method":"getVersion"}'; echo
echo "alice balance: $("$W" balance "$ALICE" --url $URL) lamports"
echo "bob balance:   $("$W" balance "$BOB" --url $URL) lamports"

echo "== 3. Falcon-signed transfer, alice -> bob, 2.5 SOL"
"$W" transfer "$WORK/alice.json" "$BOB" 2500000000 --url $URL; echo "exit code: $?"
echo "alice balance: $("$W" balance "$ALICE" --url $URL) lamports"
echo "bob balance:   $("$W" balance "$BOB" --url $URL) lamports"

echo "== 4. Bob can spend what he received (second Falcon key)"
"$W" transfer "$WORK/bob.json" "$ALICE" 1000000000 --url $URL; echo "exit code: $?"
echo "bob balance:   $("$W" balance "$BOB" --url $URL) lamports"

echo "== 5. Tampered Falcon signature, checked by RPC preflight"
"$W" transfer "$WORK/alice.json" "$BOB" 1000 --url $URL --tamper; echo "exit code: $?"

echo "== 6. Tampered Falcon signature sent past preflight, straight to the block producer"
"$W" transfer "$WORK/alice.json" "$BOB" 1000 --url $URL --tamper --skip-preflight; echo "exit code: $?"

echo "== 7. Ordinary Ed25519 transaction from the stock Solana CLI (funded faucet key)"
if command -v solana >/dev/null; then
  echo "faucet balance: $(solana -u $URL balance "$WORK/ledger/faucet-keypair.json" 2>&1)"
  solana -u $URL transfer --keypair "$WORK/ledger/faucet-keypair.json" --fee-payer "$WORK/ledger/faucet-keypair.json" \
    --allow-unfunded-recipient "$BOB" 1 2>&1 | tail -3
  echo "exit code: ${PIPESTATUS[0]}"
else
  echo "stock solana CLI not installed; skipped"
fi

echo "== 8. The chain keeps finalizing (validator flags: ${EXTRA:-none; TowerBFT with Ed25519 vote transactions})"
for c in processed finalized; do
  printf "%s slot: " $c
  curl -s -X POST -H 'content-type: application/json' "$URL" \
    -d "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"getSlot\",\"params\":[{\"commitment\":\"$c\"}]}"; echo
done
echo "final bob balance: $("$W" balance "$BOB" --url $URL) lamports"

if [ -n "$EXTRA" ]; then
  echo "== 9. Finalization proof checked from outside the validator (hash-based votes, key roots from chain)"
  "$W" verify-finality --url $URL; echo "exit code: $?"
  echo "== 10. The same proof with the block id changed"
  "$W" verify-finality --url $URL --tamper; echo "exit code: $?"
  echo "== 11. Equivocation evidence held by the node (none expected from an honest leader)"
  "$W" verify-equivocation --url $URL; echo "exit code: $?"
fi
