#!/bin/bash
# Builds the four release binaries the cluster scripts need, from the
# repository this folder is in. Usage: build.sh [cargo target folder]
# Needs about 10 GB of disk. The binaries end up in <target>/release.
set -euo pipefail
REPO="$(cd "$(dirname "$0")/.." && pwd)"
[ -z "${1:-}" ] || export CARGO_TARGET_DIR="$1"
cd "$REPO"
cargo build --release -p agave-validator --bin agave-validator
cargo build --release -p solana-genesis -p solana-keygen -p agave-pq-wallet
echo "binaries: ${CARGO_TARGET_DIR:-$REPO/target}/release/{agave-validator,solana-genesis,solana-keygen,pq-wallet}"
