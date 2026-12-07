# Building and testing

Everything here was run on one machine: macOS on an Apple M4 Max, 16 cores,
64 GB, Rust toolchain 1.98.1 (pinned by the repository), dev builds.

## Building

Use `pq-wallet/build.sh` in place of `cargo`. It passes its arguments to cargo
after setting what a macOS build needs:

- `CARGO_TARGET_DIR` is forced to a path without spaces (default
  `/tmp/agave-pq-target`, override with `PQ_TARGET_DIR`). The jemalloc and
  OpenSSL build scripts fail if the target path contains a space.
- `LIBCLANG_PATH` is set for rocksdb's bindgen.
- The real cargo is called by full path, because the repository root has its
  own `cargo` script.

```bash
pq-wallet/build.sh build -p agave-validator --bin solana-test-validator
pq-wallet/build.sh build -p agave-pq-wallet
pq-wallet/build.sh build -p solana-keygen
```

A dev build of the test validator takes under 2 minutes and about 4 GB.

## Demos

Each script starts its own test validator, runs to the end and stops it. The
first argument is the directory holding `solana-test-validator` and
`pq-wallet`, the second a work directory without spaces. A script refuses to
start if its RPC port already answers; set `PQ_DEMO_PORT_BASE` to move it.

| Script | Shows |
|---|---|
| `pq-wallet/demo.sh <bin> <work> --alpenglow` | Falcon transfers confirm; a tampered and an Ed25519 transaction are rejected; a finalization proof verifies against the chain and a tampered one is refused; the node holds no equivocation proofs |
| `pq-wallet/demo-key-root.sh <bin> <work>` | A validator commits a key root by transaction; a root too far ahead and a foreign signer are refused |
| `pq-wallet/demo-slashing.sh <bin> <work>` | Two blocks signed for one slot are reported; at the epoch boundary 9% of the offender's stake is burned |

Captured output is in [results/](results/).

## Unit suites

Several crates compile to nothing without the `agave-unstable-api` feature and
then report 0 tests. Genesis generates Ax key tables, so set a short key period
for suites that build many genesis configs.

```bash
export AX_GENESIS_KEY_PERIOD_SLOTS=512
F="--features agave-unstable-api,dev-context-only-utils"

pq-wallet/build.sh test -p agave-ax-sig
pq-wallet/build.sh test -p agave-pq-auth --features sign
pq-wallet/build.sh test -p agave-pq-wallet
pq-wallet/build.sh test -p solana-keypair
pq-wallet/build.sh test -p agave-votor-messages $F
pq-wallet/build.sh test -p agave-votor-transport $F
pq-wallet/build.sh test -p solana-tls-utils --features agave-unstable-api
pq-wallet/build.sh test -p solana-turbine $F
pq-wallet/build.sh test -p solana-gossip $F
pq-wallet/build.sh test -p solana-runtime $F -- ax_keys
pq-wallet/build.sh test -p agave-bls-sigverify $F
pq-wallet/build.sh test -p agave-votor $F -- --skip test_receive_and_send_consensus_message
pq-wallet/build.sh test -p solana-streamer $F --lib -- quic
```

The feature flags above are the ones used for `votor-messages`,
`bls-sigverify`, `votor` and `runtime`; other crates may need a different set.

The benchmark of the signature scheme:

```bash
pq-wallet/build.sh run --release -p agave-ax-sig --example bench
```

## Cluster tests

Each test runs several validators in one process and takes one to two minutes.

```bash
pq-wallet/build.sh test -p solana-local-cluster --test local_cluster -- \
  --nocapture --exact test_alpenglow_finalization_proof
```

| Test | What it shows |
|---|---|
| `test_alpenglow_1`, `test_alpenglow_4`, `test_alpenglow_4_1_offline`, `test_restart_node_alpenglow` | Inherited tests, run with Falcon identities |
| `test_alpenglow_basic_equivocation` | Inherited; needs the non-voting node path and catch-up |
| `test_alpenglow_ax_votes_verify` | Votes pass the Ax check on a healthy cluster |
| `test_alpenglow_ax_rejects_mis_keyed_validator` | A validator signing with an unregistered seed is ignored; the others keep rooting |
| `test_alpenglow_ax_no_finality_without_enough_valid_votes` | With half the stake mis-keyed nothing finalizes |
| `test_alpenglow_block_needs_leader_commitment` | A leader that cannot produce a valid commitment gets no block finalized |
| `test_alpenglow_ax_key_rotation` | Four key period boundaries with 32-slot periods |
| `test_alpenglow_ax_key_rotation_withheld_keys` | A validator that hands over no keys is dropped; the others continue |
| `test_alpenglow_lagging_validator_catches_up` | A validator far behind moves its vote window and catches up |
| `test_alpenglow_finalization_proof` | Four validators and a non-voting node all serve a proof that verifies; prints the Rotor, fragment and channel counters |
| `test_alpenglow_validator_joins_after_genesis` | A validator registers by its own transactions, gets leader slots and vote credits |
| `test_alpenglow_restart_keeps_ax_keys` | A restarted validator reads peers' key tables and its used-key journal from disk |
| `test_alpenglow_vote_bandwidth` | Prints what a validator sends on the vote transport per slot and per peer, next to the estimate of white paper 6.4. Result in `results/bandwidth-vs-paper.txt` |

The 53 local-cluster tests that do not use Alpenglow were never run and are
expected to fail: TowerBFT votes are Ed25519 transactions.

## Recorded results

The last full regression in the project notes is from 7 December 2026, on the
code as it was before that day's additions (restart safety, repair on
commitments, validators after genesis, vote credits):

| Suite | Result |
|---|---|
| `solana-keypair` | 12 pass |
| `solana-gossip` | 209 pass, plus 3 network tests |
| `agave-ax-sig` | 40 pass |
| `agave-votor-messages` | 11 pass |
| `agave-votor-transport` | 32 pass |
| `solana-turbine` | 52 pass |
| `agave-pq-auth` | 2 pass |
| `solana-tls-utils` | 9 pass |
| `solana-runtime`, `ax_keys` tests | 3 pass |
| vote program | 211 pass |
| `agave-bls-sigverify` | 11 pass, 4 fail, 17 ignored |
| `agave-votor` | 135 pass, 21 fail |
| `solana-streamer`, QUIC tests | 33 pass, 1 fail |
| Cluster tests | 13 of 13 pass, in 1,279 s |
| Three demos | exit 0 |

The three cluster tests added on 7 December (a validator joining after
genesis, restart with saved keys, vote bandwidth) are not part of that run.
The notes record two results for them:

- `test_alpenglow_restart_keeps_ax_keys` restored 6 tables from disk with 0
  votes rejected.
- `test_alpenglow_vote_bandwidth`, 4 validators over 120 slots: votes and
  approvals are 2,239 bytes per peer and slot on the wire, against the paper's
  2,148; that is 134 Mbit/s per validator at 1,500 validators and 200 ms slots,
  against 129. Key table chunks add 1,696 bytes per peer and slot, where the
  paper counts 298: the next table is re-sent in a loop, which is a tunable to
  lower before a large test.

## Load generator

```bash
pq-wallet bench-transfers <keyfile> [--count N] [--threads T] [--url URL]
```

It signs N Falcon transfers of distinct amounts to a fresh account and sends
them over T RPC connections without preflight, then reports the signing rate,
the send rate and how many landed and finalized. Nothing else may send
transactions during the run, because the landed count is the chain's
transaction counter. `--tps RATE` paces the sends; without it the run measures
how much a node drops more than what the chain can take.

Recorded (release build, one machine, see `results/`): one validator, 20,000
transfers all landed, 200,000 sent in a burst, 181,083 landed. Eight
validators (`pq-cluster/stress.sh`): 1,000 and 2,000 per second for 20 seconds
all landed and finalized; at 3,000 to 5,000 per second 18 to 41% never reached
a block. Every validator shares one CPU in these runs, so they say little
about capacity.

## Several validators

`pq-cluster/README.md` describes the scripts. On one machine:

```bash
BIN=/path/to/release ./pq-cluster/local-test.sh 5 /tmp/pq-cluster 50000
BIN=/path/to/release ./pq-cluster/stress.sh 8 /tmp/pq-stress
```

Not run across machines.

No test or build has been run from this repository's commits. The figures are
from the working tree the commits were made from. After the last change (no
Ed25519 for vote program transactions) the wallet and `agave-pq-auth` unit
tests, the three demos, the 5-validator rehearsal and the 8-validator stress
run were rerun (`results/rerun-after-fix.txt`); the cluster tests were not,
because they build with the test-only Ed25519 allowance, under which that
change has no effect.

## Inherited tests that fail or are ignored

All of these test behaviour this fork removes. They need rewriting, not
patching.

- **`agave-bls-sigverify`:** 17 tests that assert a BLS certificate is
  accepted, counted or leads to a ban are marked `#[ignore]`. 4 fail: they
  expect a ban on an invalid BLS vote signature.
- **`agave-votor`:** 21 fail. They hand the pool certificates made by other
  nodes, build BLS aggregates, or expect ParentReady from weak certs.
  `consensus_pool_service::tests::test_receive_and_send_consensus_message`
  never finishes (it waits for a certificate to be forwarded) and has to be
  skipped.
- **`solana-streamer`:** `test_simple_qos_banned_pubkey_rejected_across_source_ip`
  binds 127.0.0.2, which macOS does not have. Not related to this fork.
- **Not run, expected to fail:** `agave-bls-cert-verify`, the runtime's reward
  and finalization certificate tests, `solana-core` unit tests that build
  repair requests and pings, the non-Alpenglow cluster tests.
- **Frozen-ABI digests** of the changed gossip types are not regenerated.

## Things that cost time

- The cluster tests log at `error` for crates their filter does not name. Set
  `RUST_LOG` by hand, for example
  `RUST_LOG="error,agave_bls_sigverify=info,agave_votor_transport::server=debug"`.
- One faulty validator of four is 25% of stake, above the paper's 20% bound, so
  the mis-keyed-validator tests depend on timing. A 6-validator version would
  be the right test.
- Running many cluster tests in one process can hit a local port collision
  ("Address already in use"); rerun the test alone.
- `test_alpenglow_finalization_proof` allows under 1% of fragments with a bad
  tag: a replaced connection leaves a short window in which the two ends hold
  different keys. Dropped fragments are recovered by repair.
