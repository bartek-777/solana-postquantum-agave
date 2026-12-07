#!/bin/bash
# Run on each validator machine. Starts the validator in the foreground.
#
# Usage: start-validator.sh <folder> <genesis-ledger.tar.gz> <genesis hash> <this machine's address> [entrypoint address:port]
# <folder> is the one make-validator.sh filled. The first validator is
# started without an entrypoint; every other one names the first one's
# address and gossip port.
#
# Ports (override in the environment): GOSSIP_PORT 8001, RPC_PORT 8899,
# PORT_RANGE 8002-8050 (UDP and TCP, must be reachable by the others).
# BIND_ADDRESS (default 0.0.0.0) is the interface to listen on; <address> is
# what the other validators are told to connect to.
set -euo pipefail
DIR="${1:?usage: start-validator.sh <folder> <genesis-ledger.tar.gz> <genesis hash> <address> [entrypoint]}"
GENESIS="${2:?name the genesis ledger archive}"
GENESIS_HASH="${3:?name the genesis hash}"
HOST="${4:?name the address of this machine}"
ENTRYPOINT="${5:-}"
source "$(dirname "$0")/common.sh"
: "${GOSSIP_PORT:=8001}" "${RPC_PORT:=8899}" "${PORT_RANGE:=8002-8050}" "${BIND_ADDRESS:=0.0.0.0}"
if [ ! -d "$DIR/ledger" ]; then
  tar -xzf "$GENESIS" -C "$DIR"
fi
args=(--identity "$DIR/identity.json"
  --vote-account "$DIR/vote-account.json"
  --ledger "$DIR/ledger"
  --expected-genesis-hash "$GENESIS_HASH"
  --no-genesis-fetch --no-snapshot-fetch
  --advertised-ip "$HOST" --gossip-port "$GOSSIP_PORT"
  --dynamic-port-range "$PORT_RANGE"
  --bind-address "$BIND_ADDRESS"
  --rpc-port "$RPC_PORT" --rpc-bind-address "$BIND_ADDRESS" --full-rpc-api
  --allow-private-addr
  --no-poh-speed-test --no-os-network-limits-test
  --no-wait-for-vote-to-start-leader
  --no-xdp
  --log "$DIR/validator.log")
[ -z "$ENTRYPOINT" ] || args+=(--entrypoint "$ENTRYPOINT")
[ -z "${EXTRA_ARGS:-}" ] || args+=($EXTRA_ARGS)
exec "$BIN/agave-validator" "${args[@]}"
