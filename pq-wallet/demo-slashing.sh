#!/bin/bash
# Demo: a validator that commits to two blocks in one slot loses stake.
# Usage: demo-slashing.sh <dir with solana-test-validator and pq-wallet> <work dir without spaces>
#
# The white paper (v1.2, section 5.3) calls two block commitments for one
# slot "a slashable offense" and defines no penalty. This fork records the
# evidence on chain (after SIMD-0204) and takes the stake at the next epoch
# boundary by the formula of SIMD-0212.
#
# The chain has two validators: the one that runs (1,000,000 SOL staked)
# and one that never runs (111,111 SOL, 10% of the stake), whose vote key
# the test uses to sign two blocks. Its offense weighs ten times its stake,
# which is 30% of the total above the line, so (3 * 0.1)^2 = 9% of its
# stake is burned. The running validator loses nothing and the chain lives.
set -u
BIN="$1"; WORK="$2"
BASE="${PQ_DEMO_PORT_BASE:-39000}"
RPC_PORT=$((BASE + 899)); URL="http://127.0.0.1:$RPC_PORT"
W="$BIN/pq-wallet"
rm -rf "$WORK"; mkdir -p "$WORK"
if curl -s -m 2 -o /dev/null "$URL"; then
  echo "port $RPC_PORT is already in use by another process; set PQ_DEMO_PORT_BASE to a free range"; exit 1
fi
ALICE=$("$W" keygen "$WORK/alice.json")
AX_GENESIS_KEY_PERIOD_SLOTS=64 AX_OFFLINE_VALIDATOR_STAKE_SOL=111111 \
  "$BIN/solana-test-validator" --alpenglow --ledger "$WORK/ledger" --reset --quiet --mint "$ALICE" \
  --slots-per-epoch 96 \
  --rpc-port $RPC_PORT --faucet-port $((BASE + 1900)) --gossip-port $((BASE + 1)) \
  --dynamic-port-range $((BASE + 2))-$((BASE + 30)) > "$WORK/validator.out" 2>&1 &
VPID=$!
trap 'kill $VPID 2>/dev/null; wait $VPID 2>/dev/null' EXIT
call() {
  curl -s -m 2 -X POST -H 'content-type: application/json' "$URL" \
    -d "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"$1\",\"params\":[{\"commitment\":\"processed\"}]}"
}
slot() { call getSlot | sed 's/.*"result":\([0-9]*\).*/\1/'; }
epoch() { call getEpochInfo | sed 's/.*"epoch":\([0-9]*\).*/\1/'; }
for i in $(seq 1 120); do
  curl -s -m 2 -X POST -H 'content-type: application/json' "$URL" \
    -d '{"jsonrpc":"2.0","id":1,"method":"getHealth"}' 2>/dev/null | grep -q '"ok"' && break
  kill -0 $VPID 2>/dev/null || { echo "validator exited:"; tail -20 "$WORK/validator.out"; exit 1; }
  sleep 1
done
VOTE="$WORK/ledger/offline-vote-account-keypair.json"
HONEST="$WORK/ledger/vote-account-keypair.json"
while [ "$(slot)" -lt 12 ]; do sleep 1; done

echo "== 1. Before: both validators' stake, and an empty slashing ledger"
"$W" stake-of "$VOTE" --url $URL
"$W" stake-of "$HONEST" --url $URL | sed -n 2p
"$W" slashing-ledger --url $URL

echo "== 2. The validator signs two different blocks for one slot (test tool, its own keys)"
"$W" make-equivocation "$VOTE" --slot 8 --out "$WORK/proof.b64" --url $URL; echo "exit code: $?"

echo "== 3. A vote the validator never cast is refused by the program"
"$W" report-equivocation "$WORK/alice.json" --proof-file "$WORK/proof.b64" --tamper --url $URL; echo "exit code: $?"

echo "== 4. Anyone reports the two real votes, one transaction each"
"$W" report-equivocation "$WORK/alice.json" --proof-file "$WORK/proof.b64" --url $URL; echo "exit code: $?"

echo "== 5. Reporting them again changes nothing"
"$W" report-equivocation "$WORK/alice.json" --proof-file "$WORK/proof.b64" --url $URL; echo "exit code: $?"

echo "== 6. Until the epoch ends the stake is untouched"
"$W" stake-of "$VOTE" --url $URL

echo "== 7. Wait for the epoch boundary (slot 96)"
while [ "$(epoch)" -lt 1 ]; do
  kill -0 $VPID 2>/dev/null || { echo "validator exited:"; tail -5 "$WORK/validator.out"; break; }
  sleep 2
done
sleep 2
"$W" stake-of "$VOTE" --url $URL
"$W" stake-of "$HONEST" --url $URL | sed -n 2p
"$W" slashing-ledger --url $URL
grep -h "slashing at the start of epoch" "$WORK"/ledger/validator.log 2>/dev/null | tail -1 | sed 's/^.*slashing at/validator log: slashing at/'

echo "== 8. The chain keeps finalizing"
A=$(call getSlot | sed 's/.*"result":\([0-9]*\).*/\1/'); sleep 6
echo "slot $A, six seconds later slot $(slot)"
