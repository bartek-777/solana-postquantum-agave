#!/bin/bash
# Demo: a validator commits an Ax key root with a transaction instead of in a
# block it leads (key registry program). The node signs the transaction
# itself: its identity is the address of its Falcon-512 key.
# Usage: demo-key-root.sh <dir with solana-test-validator and pq-wallet> <work dir without spaces>
#
# The validator runs with 64-slot key periods and with its own footer
# commitments switched off, so the transaction is the only way a root for a
# period beyond the ones in genesis (1 to 4) gets on chain.
set -u
BIN="$1"; WORK="$2"
BASE="${PQ_DEMO_PORT_BASE:-38000}"
RPC_PORT=$((BASE + 899)); URL="http://127.0.0.1:$RPC_PORT"
W="$BIN/pq-wallet"
rm -rf "$WORK"; mkdir -p "$WORK"
if curl -s -m 2 -o /dev/null "$URL"; then
  echo "port $RPC_PORT is already in use by another process; set PQ_DEMO_PORT_BASE to a free range"; exit 1
fi
ALICE=$("$W" keygen "$WORK/alice.json")
AX_GENESIS_KEY_PERIOD_SLOTS=64 AX_DISABLE_FOOTER_KEY_ROOTS=1 \
  "$BIN/solana-test-validator" --alpenglow --ledger "$WORK/ledger" --reset --quiet --mint "$ALICE" \
  --rpc-port $RPC_PORT --faucet-port $((BASE + 1900)) --gossip-port $((BASE + 1)) \
  --dynamic-port-range $((BASE + 2))-$((BASE + 30)) > "$WORK/validator.out" 2>&1 &
VPID=$!
trap 'kill $VPID 2>/dev/null; wait $VPID 2>/dev/null' EXIT
slot() {
  curl -s -m 2 -X POST -H 'content-type: application/json' "$URL" \
    -d '{"jsonrpc":"2.0","id":1,"method":"getSlot","params":[{"commitment":"finalized"}]}' \
    | sed 's/.*"result":\([0-9]*\).*/\1/'
}
for i in $(seq 1 120); do
  curl -s -m 2 -X POST -H 'content-type: application/json' "$URL" \
    -d '{"jsonrpc":"2.0","id":1,"method":"getHealth"}' 2>/dev/null | grep -q '"ok"' && break
  kill -0 $VPID 2>/dev/null || { echo "validator exited:"; tail -20 "$WORK/validator.out"; exit 1; }
  sleep 1
done
ID="$WORK/ledger/validator-keypair.json"; VOTE="$WORK/ledger/vote-account-keypair.json"

echo "== 1. In key period 0, roots for periods 1 to 4 are on chain from genesis"
"$W" commit-key-root "$ID" "$VOTE" --url $URL; echo "exit code: $?"

echo "== 2. Wait for key period 1 (slot 64)"
while [ "$(slot)" -lt 70 ]; do sleep 2; done
echo "finalized slot: $(slot)"

echo "== 3. Commit the root for period 5 by transaction"
"$W" commit-key-root "$ID" "$VOTE" --url $URL; echo "exit code: $?"

echo "== 4. The same again: nothing left to commit"
"$W" commit-key-root "$ID" "$VOTE" --url $URL; echo "exit code: $?"

echo "== 5. A root too far ahead (period 9) is refused by the program"
"$W" commit-key-root "$ID" "$VOTE" --period 9 --url $URL; echo "exit code: $?"

echo "== 6. Another node (its own Falcon identity, funded) cannot commit for this validator"
OTHER=$("$W" node-keygen "$WORK/other-node.json")
echo "other node: $OTHER"
"$W" transfer "$WORK/alice.json" "$OTHER" 1000000000 --url $URL | tail -1
"$W" commit-key-root "$WORK/other-node.json" "$VOTE" --period 5 --url $URL; echo "exit code: $?"

echo "== 7. The chain keeps finalizing"
sleep 3; echo "finalized slot: $(slot)"
