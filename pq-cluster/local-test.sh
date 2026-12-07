#!/bin/bash
# Rehearsal on one machine: N validator processes on 127.0.0.1, each with its
# own ports and ledger, made and started with the same scripts a cluster of
# machines uses. Then a load run through one of them.
#
# Usage: local-test.sh <validators> <work folder> [transfers] [seconds to keep running after the load]
# TPS=<rate> paces the load (default: as fast as it can be sent).
# Short key periods and epochs by default so that a rehearsal crosses them:
#   KEY_PERIOD_SLOTS=512 SLOTS_PER_EPOCH=256
set -uo pipefail
N="${1:?usage: local-test.sh <validators> <work folder> [transfers]}"
WORK="${2:?name a work folder}"
COUNT="${3:-20000}"
export KEY_PERIOD_SLOTS="${KEY_PERIOD_SLOTS:-512}" SLOTS_PER_EPOCH="${SLOTS_PER_EPOCH:-256}"
HERE="$(cd "$(dirname "$0")" && pwd)"
source "$HERE/common.sh"
BASE="${PORT_BASE:-42000}"
rm -rf "$WORK"; mkdir -p "$WORK"
dirs=()
for i in $(seq 1 "$N"); do
  "$HERE/make-validator.sh" "$WORK/v$i" | tail -1
  dirs+=("$WORK/v$i")
done
"$HERE/make-genesis.sh" "$WORK/genesis" "${dirs[@]}" || { echo "genesis failed"; exit 1; }
HASH=$(cat "$WORK/genesis/genesis-hash")
pids=()
trap 'kill "${pids[@]}" 2>/dev/null; wait 2>/dev/null' EXIT
rpc_port() { echo $((BASE + $1 * 100 + 99)); }
for i in $(seq 1 "$N"); do
  entry=""; [ "$i" -eq 1 ] || entry="127.0.0.1:$((BASE + 101))"
  GOSSIP_PORT=$((BASE + i * 100 + 1)) RPC_PORT=$(rpc_port "$i") \
    PORT_RANGE="$((BASE + i * 100 + 2))-$((BASE + i * 100 + 60))" \
    BIND_ADDRESS=127.0.0.1 \
    "$HERE/start-validator.sh" "$WORK/v$i" "$WORK/genesis/genesis-ledger.tar.gz" "$HASH" 127.0.0.1 $entry \
    > "$WORK/v$i/stdout.txt" 2>&1 &
  pids+=($!)
done
call() { curl -s -m 2 -X POST -H 'content-type: application/json' "http://127.0.0.1:$(rpc_port "$1")" -d "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"$2\",\"params\":[$3]}"; }
slot() { call "$1" getSlot '{"commitment":"finalized"}' | sed -n 's/.*"result":\([0-9]*\).*/\1/p'; }
echo "== waiting for $N validators to finalize"
for t in $(seq 1 300); do
  ok=0
  for i in $(seq 1 "$N"); do
    s=$(slot "$i"); [ -n "$s" ] && [ "$s" -ge 20 ] && ok=$((ok + 1))
  done
  [ "$ok" -eq "$N" ] && break
  for i in $(seq 1 "$N"); do
    kill -0 "${pids[$((i - 1))]}" 2>/dev/null || { echo "validator $i exited:"; tail -5 "$WORK/v$i/stdout.txt"; tail -3 "$WORK/v$i/validator.log"; exit 1; }
  done
  sleep 1
done
[ "$ok" -eq "$N" ] || { echo "only $ok of $N validators finalized slot 20 in 300 s"; for i in $(seq 1 "$N"); do echo "v$i: slot '$(slot "$i")'"; done; exit 1; }
echo "all $N finalized slot 20 after ${t} s; finalized slots now: $(for i in $(seq 1 "$N"); do printf '%s ' "$(slot "$i")"; done)"
echo "nodes in gossip: $(call 1 getClusterNodes '' | grep -o '"pubkey"' | wc -l | tr -d ' ')"
echo "== load: $COUNT transfers through validator $N"
"$BIN/pq-wallet" bench-transfers "$WORK/genesis/load-key.json" --count "$COUNT" --threads 16 --tps "${TPS:-0}" \
  --url "http://127.0.0.1:$(rpc_port "$N")" | grep -v "^sent: \|^CONFIRMED"
sleep "${4:-10}"
echo "== after the load"
echo "finalized slots: $(for i in $(seq 1 "$N"); do printf '%s ' "$(slot "$i")"; done)"
echo "epoch: $(call 1 getEpochInfo '{"commitment":"processed"}' | sed -n 's/.*"epoch":\([0-9]*\).*/\1/p')"
for i in $(seq 1 "$N"); do
  log="$WORK/v$i/validator.log"
  echo "v$i: $(grep -c 'dropping vote with invalid proof' "$log") votes dropped, $(grep -c 'banned sender' "$log") bans, $(grep -c 'panicked' "$log") panics"
done
