# Changes relative to Agave v4.4.2

Base: `anza-xyz/agave` tag `v4.4.2`, commit `1def29ed73`. Run
`git diff --stat v4.4.2..master` for the exact list of files.

Changed code is marked in the source with comments that begin `PoC:`, usually
with the white paper section it implements.

## New crates

| Path | Crate | Purpose |
|---|---|---|
| `ax-sig/` | `agave-ax-sig` | Ax one-time signatures, key layout, key tree and distribution, relay sampling, finality and equivocation proofs, registry instruction encoding, slashing ledger. No dependency on the rest of the tree |
| `pq-auth/` | `agave-pq-auth` | Falcon transaction witnesses, address derivation, channel proof |
| `pq-wallet/` | `agave-pq-wallet` | Wallet and operator tool, load generator, build wrapper, three demo scripts |
| `programs/pq-witness/` | `solana-pq-witness-program` | No-op built-in whose instruction data carries Falcon keys and signatures |
| `programs/ax-keys/` | `solana-ax-keys-program` | Key registry: key roots, late validator registration, equivocation reports |
| `vendor/solana-keypair/` | `solana-keypair` 4.0.0, modified | `Keypair` with a Falcon kind; substituted through `[patch.crates-io]` |

## New dependencies

From crates.io: `fn-dsa-comm`, `fn-dsa-kgen`, `fn-dsa-sign`, `fn-dsa-vrfy` 0.4
(Falcon), `ml-kem` 0.3.4 with `kem`, `module-lattice` and `sha3` 0.12
(ML-KEM-768), `ctutils` 0.4.8 (was 0.4.0). `pkcs8`, `der` and `spki` are
locked as optional dependencies of `ml-kem` and are not compiled.

## Changed crates

### Transactions

| Crate | Change |
|---|---|
| `perf` | `verify_packet` checks the Falcon witness |
| `entry` | Block replay checks the Falcon witness |
| `runtime` (`bank.rs`) | `Bank::verify_transaction` checks the Falcon witness |
| `rpc` | Send and simulate paths check the witness on the wire bytes. New methods `getFinalizationProof` and `getEquivocationProofs` |
| `builtins`, `builtins-default-costs` | Register the witness and key registry built-ins; the ZK Token and ZK ElGamal proof programs are no longer built in |
| `precompiles` | No Ed25519, secp256k1 or secp256r1 precompile |
| `syscalls` | The curve syscalls are registered as functions that return `EllipticCurveNotAvailable` |
| `pq-auth` | No Ed25519 exemption for transactions with a single vote program instruction (they were verified with the account address as an Ed25519 key) |

### Consensus

| Crate | Change |
|---|---|
| `votor-messages` | `ax` field on votes; `ax.rs` (vote to key mapping, sign and verify); `approval.rs`; wire messages for key chunks, approvals and block commitments; BLS signature no longer on the wire |
| `bls-sigverify` | Votes admitted on their Ax proof; key chunks verified against on-chain roots; saved key tables; commitment copies counted per relay position; equivocation proofs stored; vote window that moves by finalization and by stake; certificates dropped unread |
| `bls-cert-verify` | Every aggregate verification returns `NotAccepted`; `attested_ranks` reads a bitmap without a signature |
| `votor` | Pool ignores and does not broadcast certificates; approvals, weak and strong certs; ParentReady from strong certs; block commitment required before notarizing; equivocation skips the window; repair on a ready commitment; Ax signing of votes and approvals; key chunk distribution; used-key journal location; vote history file carries a checksum; votes pushed to non-voting nodes |
| `runtime` | `ax_keys.rs` (genesis key accounts, key roots, slashing ledger and penalty); footers without certificates, with key roots and vote attestations; rank map that does not decompress BLS keys; genesis helpers create Falcon validators |
| `core` | Block creation loop builds footers as above and applies to the leader's bank what the footer carries; validator sets the journal and key table folders |
| `programs/vote` | Voter key tag in place of the BLS key and proof of possession |
| `genesis`, `genesis-utils` | `solana-genesis` writes the tag; genesis archive limit raised from 10 MiB to 1 GiB |

### Block dissemination

| Crate | Change |
|---|---|
| `ledger` | Helpers to read and write the 64-byte field of a shred as tag and sender; no signature assertion for Falcon leaders |
| `turbine` | `fragment_auth.rs` (MAC), `predominant_root.rs`; Rotor relays and recipients in `cluster_nodes.rs`; per-destination tags in broadcast and retransmit; MAC and sender check in place of the leader's signature check |
| `core` (`repair/`) | Falcon-signed requests, pings and pongs; batch signing on all cores; responses sealed with the fragment MAC |

### Channels and identity

| Crate | Change |
|---|---|
| `tls-utils` | `mlkem.rs` (ML-KEM-768 for rustls); crypto provider with one group and one suite; QUIC config helpers; throwaway certificates naming a Falcon identity; `channel_identity.rs` (proof send and verify) |
| `votor-transport` | Channel proof on connect and before any datagram is read; `fragment_keys.rs` (MAC keys from the TLS exporter); one client stream allowed for the proof; `wire_stats` byte counters for bandwidth measurement |
| `streamer` | Ingest server asks a staked claim for the channel proof and serves it as unstaked without one, in both QoS policies |
| `quic-client`, `tpu-client-next` | Send the channel proof; build configs through the `tls-utils` helpers |
| `gossip` | `identity.rs` (Falcon signatures, key cache); `IdentityKey` record; introductions, waiting for keys, key requests; record size limits and pull-response budget; `CrdsCountsArray` size fix |
| `keygen` | `new` and `recover` write Falcon key pairs; `verify` checks the address |

### Tests and tools

| Crate | Change |
|---|---|
| `local-cluster` | Eleven new Alpenglow cluster tests; inherited ones run with Falcon identities; enables `pq-auth`'s `legacy-ed25519-for-tests` feature |
| `test-validator` | Falcon identity, vote and stake keys; Ax key accounts at genesis; optional offline second validator |
| `genesis` | Under `--alpenglow`: embeds the SPL and core BPF programs, takes no BLS key, reads validators' Ax key accounts from files made by `pq-wallet genesis-keys` |
| `validator` | `--advertised-ip` for `agave-validator` |
| `pq-cluster/` | Scripts: `make-validator.sh`, `make-genesis.sh`, `start-validator.sh`, `local-test.sh`, `stress.sh`, `build.sh` |

## Upstream behaviour that is switched off

Each is a constant, so it can be turned back on to compare.

| Constant | Where | Value |
|---|---|---|
| `ACCEPT_CERTIFICATES_FROM_OTHER_NODES` | `votor/src/consensus_pool.rs` | `false` |
| `BROADCAST_CERTIFICATES` | `votor/src/consensus_pool_service.rs` | `false` |
| `REQUIRE_LEADER_BLOCK_COMMITMENT` | `votor/src/event_handler.rs` | `true` |
| `VOTES_CARRY_BLS` | `votor-messages/src/ax.rs` | `false` |
| `FOOTER_CARRIES_CERTIFICATES` | `runtime/src/block_component_processor.rs` | `false` |
| `FOOTER_CARRIES_VOTE_ATTESTATIONS` | `runtime/src/block_component_processor.rs` | `true` |
| `VOTE_ATTESTATIONS` | `runtime/src/validated_reward_certificate.rs` | `true` |
| `AGGREGATE_SIGNATURES_ACCEPTED` | `bls-cert-verify/src/cert_verify.rs` | `false` |
| `ACCEPT_BLS_CERTIFICATES` | `bls-sigverify/src/bls_sigverifier.rs` | `false` |
| `ELLIPTIC_CURVE_PRECOMPILES` | `precompiles/src/lib.rs` | `false` |
| `ELLIPTIC_CURVE_SYSCALLS` | `syscalls/src/lib.rs` | `false` |

## What is left

- Remove the BLS-shaped types (`VoteMessage.signature`, `VoteAggregate`,
  `Certificate.signature`, `BLSPubkeyToRankMap`) and stop linking the curve
  libraries.
- Rewrite the consensus unit tests that assume aggregates and certificate
  exchange.
- A dedicated footer field for the key root, in place of the bytes appended to
  `block_user_agent`.
- Commit key roots from inside the validator for validators that rarely lead.
- Nodes reporting equivocation proofs on their own.
- A run across machines. The genesis and launch scripts exist (`pq-cluster/`)
  and are rehearsed on one machine only. Find out why transfers are dropped on
  the way in above about 3,000 per second.
- Identify a transaction by its message without the signature, so that
  signing the same payment twice cannot execute twice.
- Lower the key table chunk rate: chunks are 1,696 bytes per peer and slot
  against the paper's 298.
- Measurements: Rotor's data bandwidth, Rotor and gossip at scale, fragment
  loss from key churn on reconnect.
