#!/bin/bash
# Run on each machine that will be a validator, once.
#
# Creates the validator's three key pairs (node identity, vote account, stake
# account; all Falcon-512) and the public key accounts it contributes to
# genesis. Usage: make-validator.sh <folder>
#
# Send two files to whoever makes the genesis: <folder>/validator.info and
# <folder>/genesis-keys.yml. Both are public. The .json key files never
# leave this machine.
set -euo pipefail
DIR="${1:?usage: make-validator.sh <folder>}"
source "$(dirname "$0")/common.sh"
mkdir -p "$DIR"
for key in identity vote-account stake-account; do
  [ -f "$DIR/$key.json" ] || "$BIN/solana-keygen" new --no-bip39-passphrase --silent --outfile "$DIR/$key.json"
done
IDENTITY=$("$BIN/solana-keygen" pubkey "$DIR/identity.json")
VOTE=$("$BIN/solana-keygen" pubkey "$DIR/vote-account.json")
STAKE=$("$BIN/solana-keygen" pubkey "$DIR/stake-account.json")
# The validator votes with its identity key (that is what solana-genesis
# makes the authorized voter), so its one-time vote keys derive from it.
"$BIN/pq-wallet" genesis-keys "$DIR/identity.json" "$VOTE" \
  --key-period-slots "$KEY_PERIOD_SLOTS" --out "$DIR/genesis-keys.yml"
echo "$IDENTITY $VOTE $STAKE" > "$DIR/validator.info"
echo "validator $IDENTITY: send $DIR/validator.info and $DIR/genesis-keys.yml to the genesis maker"
