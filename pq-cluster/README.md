# Running the fork on several machines

These scripts start a chain of this fork (Alpenglow with the post-quantum
changes, no elliptic-curve validator keys) on one or more machines, for stress
tests. They have been run with several validator processes on one machine
(`local-test.sh`). They have **not** been run across machines yet.

## What you need

- The same four release binaries on every machine, in one folder:
  `agave-validator`, `solana-genesis`, `solana-keygen`, `pq-wallet`.
  `./build.sh` builds them from this repository (about 10 GB of disk).
  Every script reads the folder from the environment variable `BIN`.
- Machines that can reach each other on the ports listed under "Ports".

## Steps

1. **On each validator machine**, once:

   ```bash
   BIN=/path/to/bin ./make-validator.sh /data/validator
   ```

   This makes the validator's node, vote account and stake account keys
   (Falcon-512) and two files to send to whoever makes the genesis:
   `validator.info` (three addresses) and `genesis-keys.yml` (the validator's
   first table of one-time vote keys and the roots of the next ones). Both are
   public. The `.json` key files stay on the machine.

2. **Once, on any machine**, with every validator's two files in a folder each:

   ```bash
   BIN=/path/to/bin ./make-genesis.sh /data/genesis /data/in/v1 /data/in/v2 /data/in/v3
   ```

   Output: `genesis-ledger.tar.gz` and `genesis-hash` (give both to every
   validator) and `load-key.json` (a funded account for the load generator).

3. **On each validator machine**, start the validator. The first one has no
   entrypoint; every other one names the first one's address and gossip port:

   ```bash
   # first validator, on 10.0.0.1
   BIN=/path/to/bin ./start-validator.sh /data/validator genesis-ledger.tar.gz "$(cat genesis-hash)" 10.0.0.1
   # the others, each with its own address
   BIN=/path/to/bin ./start-validator.sh /data/validator genesis-ledger.tar.gz "$(cat genesis-hash)" 10.0.0.2 10.0.0.1:8001
   ```

   The validator runs in the foreground and logs to
   `/data/validator/validator.log`. Nothing is finalized until validators with
   60% of the stake are up.

4. **Load**, from any machine that can reach a validator's RPC port:

   ```bash
   /path/to/bin/pq-wallet bench-transfers load-key.json --count 200000 --threads 16 --url http://10.0.0.2:8899
   ```

   It signs the transfers first, sends them, and reports how many landed, how
   fast, and how many were finalized. Add `--tps 2000` to pace the sends: a
   node drops what it is sent faster than it can pass on to the leaders, so
   an unpaced run measures the drop rate more than the chain. All transfers debit the one load
   account, so they execute one after another; this measures the transaction
   path, not parallel execution.

## Settings

Set these in the environment of `make-validator.sh` **and** `make-genesis.sh`
(they must agree), before step 1:

| Variable | Default | Meaning |
|---|---|---|
| `KEY_PERIOD_SLOTS` | 18000 | Slots per key period (the white paper's value, two hours). Each validator generates a 5.6 MB key table per period; making the genesis file for it takes a few seconds per validator. |
| `SLOTS_PER_EPOCH` | 432000 | Slots per epoch. Stake changes and slashing apply at epoch boundaries. |
| `SLOT_MS` | 400 | Slot time: 400, 350, 300, 250 or 200 ms. Without this setting a development genesis runs at 400 ms in its first epoch and 200 ms from the second. |
| `STAKE_SOL` | 1000000 | Stake of every validator at genesis. |
| `NODE_SOL` | 500 | Balance of every validator's node account. |
| `LOAD_SOL` | 100000000 | Balance of the load generator's account. |

For a test that should cross key periods and epochs quickly, use for example
`KEY_PERIOD_SLOTS=512 SLOTS_PER_EPOCH=256`.

## Ports

Per validator, reachable from all the others (override in the environment of
`start-validator.sh`):

| Variable | Default | Protocol |
|---|---|---|
| `GOSSIP_PORT` | 8001 | UDP and TCP |
| `PORT_RANGE` | 8002-8050 | UDP (blocks, repair, votes, transactions) |
| `RPC_PORT` | 8899 | TCP (and the next port for websockets) |

`BIND_ADDRESS` (default `0.0.0.0`) is the interface to listen on. The address
given to `start-validator.sh` is what the others are told to connect to; behind
NAT that is the public address.

## Rehearsal on one machine

```bash
BIN=/path/to/bin ./local-test.sh 5 /tmp/pq-cluster 50000
```

(`TPS=2000` in front paces the load.) It
makes five validators, a genesis, starts five validator processes on
127.0.0.1 with separate ports, waits until all have finalized slot 20, sends
50,000 transfers through the last one and prints each validator's finalized
slot and its counts of rejected votes, bans and panics.

## Stress run on one machine

```bash
BIN=/path/to/bin ./stress.sh 8 /tmp/pq-stress
```

starts eight validators, measures an idle period, ramps the load (`RATES`,
default 1,000 to 4,000 transfers per second, `SECONDS_PER_RATE` each), then
stops one validator, then a second, restarts both, and finally checks that
all validators end on the same finalized slot. Each phase prints the slot
rate, how many transfers landed and finalized, and the bytes each validator
sent. The ledgers of a run take tens of gigabytes: about 2 x transfers x
1.8 kB per validator.

## After the start

- **Adding a validator later** (tested inside one process by the cluster
  tests, not rehearsed with these scripts): make its three keys with `solana-keygen new`,
  fund its node address, then
  `pq-wallet register-validator identity.json vote-account.json stake-account.json --stake LAMPORTS --url ...`
  and start it with `EXTRA_ARGS="--authorized-voter /path/vote-account.json"`
  (a validator registered this way votes with its vote account key, one from
  genesis with its identity). Until it leads blocks, run
  `pq-wallet commit-key-root identity.json vote-account.json` every few key
  periods.
- **Slashing:** `pq-wallet report-equivocation <keyfile> --url ...` puts the
  proofs a node holds on chain; the stake is taken at the next epoch boundary.
- **Checking finality from outside:** `pq-wallet verify-finality --url ...`.

## Known limits

- Not run across machines. Firewalls, NAT and clock differences are untested.
- A restarted validator reads the others' key tables back from its ledger
  folder. One that was down across a key period has to receive the current
  tables again first (they are re-sent continuously); how long that takes
  at the white paper's 5.6 MB per table is not measured.
- Every validator must be started from the same `genesis-ledger.tar.gz`;
  there is no snapshot download in these scripts, so a validator that joins
  long after the start replays the chain from slot 0 by repair.
- The chain has no elliptic-curve programs: the Ed25519, secp256k1 and
  secp256r1 signature checks, the curve syscalls and the ZK ElGamal proof
  programs are refused. Programs that depend on them (for example Token-2022
  confidential transfers) do not work.
- The TowerBFT mode of the validator does not work with these keys.
