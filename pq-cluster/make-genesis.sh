#!/bin/bash
# Run once, by whoever starts the chain, after collecting every validator's
# validator.info and genesis-keys.yml.
#
# Usage: make-genesis.sh <out folder> <validator folder>...
# Each validator folder holds that validator's validator.info and
# genesis-keys.yml (nothing secret).
#
# Writes <out>/genesis-ledger.tar.gz (give it to every validator),
# <out>/genesis-hash (every validator checks it at start) and
# <out>/load-key.json (a funded Falcon account for load tests).
set -euo pipefail
OUT="${1:?usage: make-genesis.sh <out folder> <validator folder>...}"; shift
[ $# -ge 1 ] || { echo "name at least one validator folder" >&2; exit 1; }
source "$(dirname "$0")/common.sh"
rm -rf "$OUT/ledger"; mkdir -p "$OUT"
[ -f "$OUT/load-key.json" ] || "$BIN/pq-wallet" keygen "$OUT/load-key.json" > /dev/null
LOAD=$("$BIN/pq-wallet" address "$OUT/load-key.json")
"$BIN/pq-wallet" genesis-common --key-period-slots "$KEY_PERIOD_SLOTS" --out "$OUT/common.yml"
args=(--alpenglow --cluster-type development --ledger "$OUT/ledger"
  --faucet-pubkey "$LOAD" --faucet-lamports $((LOAD_SOL * LAMPORTS_PER_SOL))
  --slots-per-epoch "$SLOTS_PER_EPOCH"
  --bootstrap-validator-lamports $((NODE_SOL * LAMPORTS_PER_SOL))
  --bootstrap-validator-stake-lamports $((STAKE_SOL * LAMPORTS_PER_SOL))
  --max-genesis-archive-unpacked-size 4294967296
  --primordial-accounts-file "$OUT/common.yml")
# The slot time: switch off the reduction steps below SLOT_MS.
for step in 350:iBRL5RuWhw4yqaAZu96RUULHckHTZAoe2b77qaV38JZ 300:iBRLL3k18HST852F1Mf3Lv83waTNQmmqvKDxvYGwQFL \
            250:iBRLMc81UjRa8fn8A6eE8bJTnRbgQoPTynM51akENCV 200:iBRLjhJnkmDZgNoZRDMW11d8ZV7HvsL3vAyRjZB5npW; do
  [ "${step%%:*}" -ge "$SLOT_MS" ] || args+=(--deactivate-feature "${step#*:}")
done
for dir in "$@"; do
  read -r identity vote stake < "$dir/validator.info"
  args+=(--bootstrap-validator "$identity" "$vote" "$stake"
    --primordial-accounts-file "$dir/genesis-keys.yml")
done
"$BIN/solana-genesis" "${args[@]}" > "$OUT/genesis.txt"
grep -i "genesis hash" "$OUT/genesis.txt" | awk '{print $NF}' > "$OUT/genesis-hash"
[ -s "$OUT/genesis-hash" ] || { echo "no genesis hash in $OUT/genesis.txt" >&2; exit 1; }
tar -czf "$OUT/genesis-ledger.tar.gz" -C "$OUT" ledger
echo "genesis for $# validator(s), ${SLOT_MS} ms slots, hash $(cat "$OUT/genesis-hash")"
echo "give every validator: $OUT/genesis-ledger.tar.gz and $OUT/genesis-hash"
echo "load generator account: $LOAD (key in $OUT/load-key.json)"
