#!/bin/bash
# Stress run on one machine: N validator processes, a load ramp, then
# validators stopped and restarted under load. Prints one block of figures
# per phase. Usage: stress.sh <validators> <work folder>
#
# Environment: RATES (default "1000 2000 3000 4000", transfers per second),
# SECONDS_PER_RATE (20), KEY_PERIOD_SLOTS (18000, the white paper's),
# SLOTS_PER_EPOCH (8192), SLOT_MS (400), PORT_BASE (43000).
# Keep an epoch longer than the longest outage in the run: a validator that
# falls more than about an epoch behind needs a snapshot to come back, and
# these scripts do not fetch one.
set -uo pipefail
N="${1:?usage: stress.sh <validators> <work folder>}"
WORK="${2:?name a work folder}"
export KEY_PERIOD_SLOTS="${KEY_PERIOD_SLOTS:-18000}" SLOTS_PER_EPOCH="${SLOTS_PER_EPOCH:-8192}"
RATES="${RATES:-1000 2000 3000 4000}"
PER_RATE="${SECONDS_PER_RATE:-20}"
HERE="$(cd "$(dirname "$0")" && pwd)"
source "$HERE/common.sh"
BASE="${PORT_BASE:-43000}"
rm -rf "$WORK"; mkdir -p "$WORK"
dirs=()
for i in $(seq 1 "$N"); do
  "$HERE/make-validator.sh" "$WORK/v$i" > /dev/null
  dirs+=("$WORK/v$i")
done
"$HERE/make-genesis.sh" "$WORK/genesis" "${dirs[@]}" > "$WORK/genesis.out" 2>&1 || { cat "$WORK/genesis.out"; exit 1; }
HASH=$(cat "$WORK/genesis/genesis-hash")
echo "== $N validators, $SLOT_MS ms slots, key periods of $KEY_PERIOD_SLOTS slots, epochs of $SLOTS_PER_EPOCH slots, genesis $HASH"
pids=()
trap 'kill "${pids[@]}" 2>/dev/null; wait 2>/dev/null' EXIT
rpc_port() { echo $((BASE + $1 * 100 + 99)); }
start() {
  local i=$1 entry=""
  [ "$i" -eq 1 ] || entry="127.0.0.1:$((BASE + 101))"
  GOSSIP_PORT=$((BASE + i * 100 + 1)) RPC_PORT=$(rpc_port "$i") \
    PORT_RANGE="$((BASE + i * 100 + 2))-$((BASE + i * 100 + 60))" BIND_ADDRESS=127.0.0.1 \
    "$HERE/start-validator.sh" "$WORK/v$i" "$WORK/genesis/genesis-ledger.tar.gz" "$HASH" 127.0.0.1 $entry \
    >> "$WORK/v$i/stdout.txt" 2>&1 &
  pids[$((i - 1))]=$!
}
call() { curl -s -m 2 -X POST -H 'content-type: application/json' "http://127.0.0.1:$(rpc_port "$1")" -d "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"$2\",\"params\":[$3]}"; }
slot() { call "$1" getSlot "{\"commitment\":\"$2\"}" | sed -n 's/.*"result":\([0-9]*\).*/\1/p'; }
alive() { kill -0 "${pids[$(($1 - 1))]}" 2>/dev/null; }
# Bytes sent by a validator process so far, all sockets.
sent_bytes() { nettop -P -L 1 -x -J bytes_out -p "${pids[$(($1 - 1))]}" 2>/dev/null | tail -1 | awk -F, '{print $2 + 0}'; }
all_sent() { local total=0; for i in $(seq 1 "$N"); do alive "$i" && total=$((total + $(sent_bytes "$i"))); done; echo $total; }
cpu() { ps -o %cpu= -p "$(IFS=,; echo "${pids[*]}")" 2>/dev/null | awk '{s += $1} END {printf "%.0f", s}'; }
wait_finalized() { # <validator> <slot> <seconds>
  for t in $(seq 1 "$3"); do
    s=$(slot "$1" finalized); [ -n "$s" ] && [ "$s" -ge "$2" ] && return 0
    sleep 1
  done
  return 1
}
# One phase: runs "$@" in the foreground and prints what the chain did meanwhile.
phase() {
  local name="$1" rpc="$2"; shift 2
  local s0 p0 b0 t0 s1 b1 t1
  s0=$(slot "$rpc" finalized); b0=$(all_sent); t0=$(date +%s)
  "$@"
  s1=$(slot "$rpc" finalized); p0=$(slot "$rpc" processed); b1=$(all_sent); t1=$(date +%s)
  local secs=$((t1 - t0)); [ "$secs" -gt 0 ] || secs=1
  local running=0; for i in $(seq 1 "$N"); do alive "$i" && running=$((running + 1)); done
  echo "   [$name] ${secs}s: finalized slots $s0 -> $s1 ($(( (s1 - s0) * 100 / secs ))e-2 per second), not yet final $((p0 - s1)) slot(s), $running validators up, $(( (b1 - b0) * 8 / secs / 1000 / running )) kbit/s sent per validator, CPU $(cpu)% of one core in all"
}
load() { "$BIN/pq-wallet" bench-transfers "$WORK/genesis/load-key.json" --count "$(($1 * $2))" --threads 16 --tps "$1" --url "http://127.0.0.1:$(rpc_port "$3")" | grep -E "^landed|^finalized|never reached|every transfer|FAILED" | sed 's/^/      /'; }

for i in $(seq 1 "$N"); do start "$i"; done
for i in $(seq 1 "$N"); do
  wait_finalized "$i" 20 300 || { echo "validator $i did not finalize slot 20"; tail -3 "$WORK/v$i/validator.log"; exit 1; }
done
echo "== all $N validators finalized slot 20"

echo "== idle"
phase idle 1 sleep 20

echo "== load ramp through validator 2"
for rate in $RATES; do
  echo "   $rate transfers per second for ${PER_RATE}s:"
  phase "$rate/s" 1 load "$rate" "$PER_RATE" 2
done

LOW=$(echo $RATES | awk '{print $1}')
echo "== one validator stopped (validator $N), load $LOW per second"
kill "${pids[$((N - 1))]}"; wait "${pids[$((N - 1))]}" 2>/dev/null
phase "1 down" 1 load "$LOW" "$PER_RATE" 2

SECOND=$((N - 1))
echo "== two validators stopped ($N and $SECOND), load $LOW per second"
kill "${pids[$((SECOND - 1))]}"; wait "${pids[$((SECOND - 1))]}" 2>/dev/null
phase "2 down" 1 load "$LOW" "$PER_RATE" 2

echo "== both restarted"
T0=$(date +%s)
start "$SECOND"; start "$N"
TARGET=$(( $(slot 1 finalized) + 40 ))
for i in "$SECOND" "$N"; do
  if wait_finalized "$i" "$TARGET" 240; then
    echo "   validator $i back and finalizing slot $TARGET after $(( $(date +%s) - T0 ))s"
  else
    echo "   validator $i NOT back after 240s (finalized slot '$(slot "$i" finalized)', cluster at $(slot 1 finalized))"
  fi
done
phase "after restart" 1 load "$LOW" "$PER_RATE" 2

echo "== settling (no load): do all validators reach the same finalized slot?"
T0=$(date +%s); settled=no
for t in $(seq 1 "${SETTLE_SECONDS:-180}"); do
  lo=999999999; hi=0
  for i in $(seq 1 "$N"); do s=$(slot "$i" finalized); s=${s:-0}; [ "$s" -lt "$lo" ] && lo=$s; [ "$s" -gt "$hi" ] && hi=$s; done
  if [ $((hi - lo)) -le 2 ]; then settled=yes; break; fi
  sleep 1
done
echo "   all within 2 slots of each other: $settled, after $(( $(date +%s) - T0 ))s (lowest $lo, highest $hi)"

echo "== end"
echo "   finalized slots: $(for i in $(seq 1 "$N"); do printf '%s ' "$(slot "$i" finalized)"; done)"
echo "   epoch $(call 1 getEpochInfo '{"commitment":"processed"}' | sed -n 's/.*"epoch":\([0-9]*\).*/\1/p'), key period $(( $(slot 1 processed) / KEY_PERIOD_SLOTS ))"
for i in $(seq 1 "$N"); do
  log="$WORK/v$i/validator.log"
  echo "   v$i: $(grep -c 'dropping vote with invalid proof' "$log") votes rejected, $(grep -c 'banned sender' "$log") bans, $(grep -c 'panicked' "$log") panics, $(grep -c 'used one-time keys read' "$log") journal reads, $(grep -c 'read back from disk' "$log") key table restores"
done
