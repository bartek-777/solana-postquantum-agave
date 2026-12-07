#!/bin/bash
# Builds or tests the fork with the settings this machine needs.
# Usage: pq-wallet/build.sh <cargo args...>      e.g.  pq-wallet/build.sh build -p agave-validator --bin solana-test-validator
#
# Why a wrapper:
#  * jemalloc and OpenSSL build scripts fail if the target path contains spaces, so the
#    target directory is forced to a space-free path (override with PQ_TARGET_DIR);
#  * rocksdb's bindgen needs libclang, which macOS does not put on the default path;
#  * the repo root contains its own `cargo` script, so the real one is called by full path.
set -e
cd "$(dirname "$0")/.."
export CARGO_TARGET_DIR="${PQ_TARGET_DIR:-/tmp/agave-pq-target}"
export CARGO_PROFILE_DEV_DEBUG=0 CARGO_INCREMENTAL=0
for p in "$(xcode-select -p 2>/dev/null)/Toolchains/XcodeDefault.xctoolchain/usr/lib" /Library/Developer/CommandLineTools/usr/lib; do
  if [ -f "$p/libclang.dylib" ]; then export LIBCLANG_PATH="$p" DYLD_FALLBACK_LIBRARY_PATH="$p"; break; fi
done
exec "$HOME/.cargo/bin/cargo" "$@"
