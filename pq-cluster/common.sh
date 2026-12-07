# Settings shared by the cluster scripts. Override any of them in the
# environment before calling a script.
#
# BIN: folder with the release binaries agave-validator, solana-genesis,
# solana-keygen and pq-wallet (build them with ./build.sh).
: "${BIN:?set BIN to the folder with agave-validator, solana-genesis, solana-keygen and pq-wallet}"
# Slots per key period. The white paper's value is 18000 (two hours); every
# validator then generates a 5.6 MB key table per period.
: "${KEY_PERIOD_SLOTS:=18000}"
# Slots per epoch (stake changes and slashing apply at epoch boundaries).
: "${SLOTS_PER_EPOCH:=432000}"
# Slot time in milliseconds: 400, 350, 300, 250 or 200. Upstream shortens
# the slot in steps through four features; a development genesis has them
# all on, which takes effect at the first epoch boundary (400 ms before it,
# 200 ms after). The scripts switch off the steps below SLOT_MS, so the
# slot time is the same from the start. (With 200 the first epoch still
# runs at 400 ms.)
: "${SLOT_MS:=400}"
# Stake of every validator at genesis, and the balance of its node, in SOL.
: "${STAKE_SOL:=1000000}"
: "${NODE_SOL:=500}"
# Balance of the load generator's account at genesis, in SOL.
: "${LOAD_SOL:=100000000}"
LAMPORTS_PER_SOL=1000000000
for tool in agave-validator solana-genesis solana-keygen pq-wallet; do
  [ -x "$BIN/$tool" ] || { echo "missing $BIN/$tool" >&2; exit 1; }
done
