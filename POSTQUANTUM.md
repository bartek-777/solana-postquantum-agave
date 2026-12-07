# Post-quantum Agave (proof of concept)

This repository is [Agave](https://github.com/anza-xyz/agave) at tag `v4.4.2`
with its elliptic-curve cryptography replaced by post-quantum schemes, following
section 5 of the Alpenglow white paper v1.2 (29 July 2026).

It is currently a proof of concept: unaudited, built and tested on one machine.
Do not run it with real funds. Today it starts from a fresh chain and is not
yet wire-compatible with Solana mainnet, with upstream Agave or with any other
post-quantum implementation. A migration path for existing accounts and
validators is the next piece of work.

The upstream history is kept unchanged below the tag `v4.4.2`. Everything after
it is this fork. `git diff v4.4.2..master` shows the whole change.

## What is replaced

| Where | Upstream | This fork |
|---|---|---|
| Transaction signatures | Ed25519 | Falcon-512 (FN-DSA), carried in a witness instruction |
| Account and node addresses | Ed25519 public key | SHA-256 of a scheme tag and the Falcon public key |
| Validator votes | BLS12-381, aggregated into certificates | Ax: hash-based one-time signatures (WOTS-TS), no aggregation |
| Certificates | Exchanged between nodes and put in blocks | Local events, driven by votes and approval messages |
| Block fragments (shreds) | Signed by the leader | Pairwise MAC per hop, plus the leader's Ax-signed block commitment |
| Block dissemination | Turbine tree | Rotor: one sampled relay per shred, which sends to everyone |
| QUIC key exchange | X25519 | ML-KEM-768 only, AES-256-GCM only |
| Peer authentication | Ed25519 certificate | Falcon signature over the TLS session's exporter |
| Gossip and repair | Ed25519 signatures | Falcon-512 signatures, keys distributed by gossip |
| Vote account | Holds a BLS public key | Holds a tag that is not a key |
| Curve programs for user transactions | Ed25519, secp256k1 and secp256r1 precompiles, curve syscalls, ZK ElGamal proof program | Precompiles removed, syscalls refuse, proof programs not built in |

No elliptic-curve key is created for a node, a vote account or a stake account,
and no elliptic-curve signature decides anything in consensus, block
propagation or transaction processing. What still uses a curve is listed under
"Known limits".

## Documents

| File | Contents |
|---|---|
| [docs/postquantum/design.md](docs/postquantum/design.md) | Formats, rules and constants of every component, and where each departs from the paper |
| [docs/postquantum/changes.md](docs/postquantum/changes.md) | What changed relative to `v4.4.2`, crate by crate |
| [docs/postquantum/testing.md](docs/postquantum/testing.md) | How to build, run the demos and run the tests; which inherited tests fail and why |
| [docs/postquantum/results/](docs/postquantum/results/) | Captured output of the demos, the benchmark, the cluster tests and the load and stress runs |
| [pq-cluster/README.md](pq-cluster/README.md) | Scripts to make a genesis and start validators on several machines, and a stress run on one |

## Conformance to the white paper

Sections refer to the Alpenglow white paper v1.2. "Ours" marks a choice the
paper leaves open.

| Item | Status |
|---|---|
| 5.1 Falcon-512 transaction signatures, hashed addresses | Done. The carrying format is ours |
| 5.2 Ax parameters, sizes, 9 + 4 keys per slot, payload-free signatures | Done. Hash function and encoding are ours; the paper names none |
| 5.2 Keys cached by peers, signatures without Merkle paths | Done |
| 5.2 Per-epoch key root committed on chain before the epoch | Done. How it gets on chain is ours: the leader's block footer, up to 4 key periods ahead, or a transaction |
| 5.2 Epoch length 18,000 slots | Done. It is a genesis parameter, so tests can use short periods |
| 5.3 Block commitment required before voting | Done |
| 5.3 Commitment sent through relays, gamma copies | Done: 64 relay positions per slot, 32 needed |
| 5.3 Fragments without leader signature, symmetric authentication | Done: pairwise MAC per hop, keys from the post-quantum channels |
| 5.3 Repair once gamma commitment copies are seen | Done, after a 400 ms delay (our reading of "if necessary") |
| 5.3 Conflicting commitments skip the window; slashing evidence | Done. The paper specifies no slashing rule; ours follows SIMD-0204 and SIMD-0212 |
| 2.2 / 6.1 Rotor with partition sampling of relays | Done under Alpenglow. Not measured beyond 5 nodes |
| 5.4 Weak and strong certs, approvals, ParentReady from strong certs, timeout | Done |
| 5.4 No aggregate signatures | Done: none is created, sent or accepted. BLS-shaped types remain in the code, unused |
| 5.7 ML-KEM-768 channels, AES-192 minimum | Done: ML-KEM-768 only, AES-256-GCM only, on every QUIC channel |
| 5.7 External finalization proofs | Done, all three forms, served over RPC and verified by the wallet |
| 5.7 Standstill re-broadcast of votes and approvals | Done |
| 6.4 Bandwidth figures | Votes and approvals measured: 2,239 bytes per peer and slot on the wire against the paper's 2,148 (4% above; QUIC framing and 13 bytes of extra fields per message). Key table chunks are 1,696 bytes per peer and slot against the paper's 298, because tables are re-sent in a loop. Rotor's data bandwidth is not measured |

## Quick start

macOS on Apple silicon is the only platform this was built on.

```bash
# Build the test validator and the wallet (dev build, about 4 GB of output).
pq-wallet/build.sh build -p agave-validator --bin solana-test-validator
pq-wallet/build.sh build -p agave-pq-wallet

# End to end on one validator: Falcon transfers, a tampered and an Ed25519
# transaction rejected, a finalization proof verified against the chain.
pq-wallet/demo.sh /tmp/agave-pq-target/debug /tmp/pq-demo --alpenglow
```

`pq-wallet/build.sh` is `cargo` with the settings a macOS build needs; see
[docs/postquantum/testing.md](docs/postquantum/testing.md). The validator must
run with `--alpenglow`: TowerBFT votes are Ed25519 transactions, and this fork
accepts no Ed25519 signature on any transaction.

## Known limits

- **Prototype quality, one machine.** Everything was run on one computer. The
  largest run is 8 validator processes sharing its CPU: 2,000 Falcon transfers
  per second all landed and finalized in 20-second runs, 2 to 8% were dropped
  on the way in during one-minute runs, and above 3,000 per second 18 to 41%
  were dropped; the cause is not investigated. The chain kept finalizing with
  one and two of eight validators stopped and after they came back. The
  scripts for several machines (`pq-cluster/`) have not been run across
  machines.
- **Signing the same payment twice gives two transactions.** Falcon signatures
  are randomized and the signature is part of the message, so a wallet that
  signs again on a retry pays twice. Resend the same bytes. Nobody else can
  produce a second signature: the decoder accepts one encoding only.
- **Two signers at most** fit in a 4,096-byte transaction, because each brings
  its 897-byte public key.
- **Programs that need the curve** (for example Token-2022 confidential
  transfers, or a program that checks an Ed25519 signature through the
  precompile) do not work.
- **Not compatible** with stock Solana tooling. The CLI, faucet, program deploy
  and web wallets cannot sign for this chain. `pq-wallet` covers transfers and
  the operator commands.
- **Falcon implementation.** `fn-dsa` 0.4 is a pure Rust implementation whose
  documentation warns that the final FIPS 206 encoding may differ. Falcon
  signing is the side-channel-sensitive part of this design; nothing here
  hardens it.
- **Ax encoding** is ours, so signatures are not interchangeable with any other
  implementation of the paper.
- **Still elliptic-curve, knowingly:** the throwaway key in the TLS handshake
  (it carries no trust; identity comes from the Falcon proof), and the BLS and
  Ed25519 libraries, which are still compiled because inherited types and tests
  use them. A server is not authenticated to its clients.
- **Vote credits** come from the leader's unsigned attestation of who voted. A
  leader can credit a validator that did not vote. Credits are shares of a
  fixed amount, so this moves rewards and creates no money.
- **Slashing** is this fork's rule, built from two published drafts of which one was
  withdrawn. Nodes store equivocation proofs but do not report them on their
  own.
- **Validators that rarely lead** must commit their key roots by transaction
  (`pq-wallet commit-key-root`); nothing in the validator does it for them.
- **Inherited tests.** Unit tests written for certificate exchange, BLS
  aggregates or TowerBFT fail or are ignored; the list is in
  [docs/postquantum/testing.md](docs/postquantum/testing.md).

## Licence

Apache-2.0, as upstream. See [LICENSE](LICENSE). The files changed by this fork
are listed in [docs/postquantum/changes.md](docs/postquantum/changes.md).
`vendor/solana-keypair` is a modified copy of `solana-keypair` 4.0.0
(Apache-2.0).
