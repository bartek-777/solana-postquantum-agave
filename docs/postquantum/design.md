# Design

How each part of the fork works, with its formats and constants. Sections refer
to the Alpenglow white paper v1.2. Where the paper leaves something open, the
choice made here is marked **ours**.

Contents:

1. [Transactions and addresses](#1-transactions-and-addresses)
2. [Ax vote signatures](#2-ax-vote-signatures)
3. [Keys on chain](#3-keys-on-chain)
4. [Consensus: votes, approvals, certificates](#4-consensus-votes-approvals-certificates)
5. [Block commitment](#5-block-commitment)
6. [Block dissemination](#6-block-dissemination)
7. [Channels](#7-channels)
8. [Node identity, gossip and repair](#8-node-identity-gossip-and-repair)
9. [Key registry program](#9-key-registry-program)
10. [Slashing](#10-slashing)
11. [Finalization proofs](#11-finalization-proofs)
12. [Vote accounts and vote credits](#12-vote-accounts-and-vote-credits)
13. [Restart safety](#13-restart-safety)
14. [Environment variables and counters](#14-environment-variables-and-counters)

## 1. Transactions and addresses

Paper 5.7 says "Falcon-512 or ML-DSA-44" and "hash the public key into the
32-byte key space". The rest is **ours**. Crates: `pq-auth`,
`programs/pq-witness`.

- **Address** = SHA-256(`"solana-pq-address-v1"` | scheme byte | public key).
  Scheme 1 is Falcon-512.
- **Wire format** is an unmodified v1 transaction (SIMD-0385, 4,096 bytes).
  Falcon keys and signatures are the data of one instruction to the witness
  program `PqWitness1111111111111111111111111111111111`:
  `version(1) | n | n x (scheme | public key 897 | signature 666)`. Entry `i`
  authorises signer `i`.
- **Signed bytes** are the serialized message with every witness signature
  field zeroed, under the FN-DSA domain context `"solana-pq-transaction-v1"`.
- **The 64-byte signature slot** must equal
  SHA-256(tag0 | signature) | SHA-256(tag1 | signature). Transaction ids stay
  64 bytes, so RPC and ledger code are untouched.
- v1 transactions must set `compute_unit_limit` and
  `loaded_accounts_data_size_limit`; unset means zero.
- A transfer with one signer is 1,830 bytes. Two signers (1,563 bytes each) is
  the most that fits.

Verification replaces the Ed25519 loop in four places: packet ingest
(`perf/src/sigverify.rs`), block replay (`entry/src/entry.rs`),
`Bank::verify_transaction`, and the RPC send and simulate paths.

Open: whether a third party can re-encode a valid Falcon signature and so
change a transaction id was not analysed. The message-hash status cache still
prevents a second execution.

## 2. Ax vote signatures

Paper 5.2. Crate: `ax-sig`.

- **Scheme:** WOTS-TS, target-sum Winternitz one-time signatures, with the
  recommended row of table 13: `w = 32`, `T = 781`, 39 chains, 24-byte hashes,
  16-byte randomizer, 192-bit security.
- **Sizes:** signature 952 bytes, public key 24 bytes, payload-free
  signature 24 bytes (a revealed preimage; used for skip, skip-fallback and
  finalize votes and their approvals).
- **Ours:** SHA-256 truncated to 24 bytes, the tweak layout, the
  digest-to-chunk mapping. Not wire-compatible with any other implementation.
- **Keys per slot** (table 14), 13 one-time values:

  | Index | Use |
  |---|---|
  | 0 | notarize |
  | 1 to 3 | notarize-fallback |
  | 4 | notarization approval |
  | 5 to 8 | notarize-fallback approvals |
  | 9 | skip |
  | 10 | skip-fallback |
  | 11 | finalize |
  | 12 | skip approval |

- **Key periods.** Keys are grouped into periods of `period_slots` slots,
  18,000 by default (the paper's epoch). One table is 234,000 values, 5.36 MiB.
  All periods derive from one seed, a hash of the voter key's secret bytes.
- **Key tree.** One leaf per one-time value, 16 leaves per slot (13 padded),
  slots padded to a power of two: 19 levels at 18,000 slots, as in the paper.
  The root is what goes on chain.
- **Distribution.** A table is sent to peers in chunks of two slots (26 values,
  624 bytes) with a 14-level Merkle path (336 bytes): 9,000 chunks per table,
  992 bytes on the wire. Each validator sends 2 chunks of its next table and 1
  of its current table per slot, cycling, so lost datagrams are covered by
  repetition and a node that joins mid-period is whole after at most half a
  period.
- **Receiving.** `PeerKeys` holds each peer's tables by period. A chunk is
  accepted only against a root read from the rooted bank.
- **Signing.** `VoteSigner` refuses to sign a second, different message with a
  one-time key. Signing the same message again returns the same proof. Tables
  are generated on a background thread (about 150 CPU-seconds each at 18,000
  slots).

Measured on an Apple M4 Max, release build of the crate
(`results/ax-benchmark.txt`): verify 11.7 µs (paper 7.5 µs), sign 649 µs
(paper 202 µs), grinding 16,141 attempts on average (paper about 2^14).

## 3. Keys on chain

Paper 5.2 says a root per epoch is "committed on chain before epoch e starts".
How is **ours**. Code: `runtime/src/ax_keys.rs`, `ax-sig/src/finality.rs`.

All accounts are owned by the key registry program
`AxKeys1111111111111111111111111111111111111`.

| Account | Address | Contents |
|---|---|---|
| Key config | `votes::config_address` | Key period length. 20 bytes, from genesis |
| Key table | Address with seed of the vote account, seed `ax-key-table` | The whole table of key period 0. Genesis validators only |
| Key roots | Address with seed of the vote account, seed `ax-key-roots` | Up to 8 `(period, root)` entries, magic `AXROOTS2` |
| Slashing ledger | SHA-256(`"agave-slashing-ledger-v1"`) | Pending votes and offenses, 17,036 bytes |

A root gets on chain in one of two ways, under one rule (`add_key_root`):

1. **Block footer.** A leader puts `(period, root)` for one of its own coming
   periods in the footer of a block it produces. Replay records it; the leader
   applies the same change to its own bank.
2. **Transaction.** `CommitKeyRoot` to the registry program, signed by the
   validator's node.

The rule: only for a period after the current one and at most 4 ahead, once per
period (first commitment wins), only for the block's leader or the signer's own
vote account. The root of the previous period is kept so that an equivocation
in it can still be reported.

Genesis holds each validator's period 0 table, the period 0 root and its first
roots: periods 1 to 4 for short test periods, period 1 only at 18,000 slots.

Shortcut: in a footer the commitment rides at the end of the
`block_user_agent` bytes behind the marker `\0AXROOT` (39 bytes). A dedicated
footer field would be the proper place.

Limit: a validator must lead a block at least once every 4 key periods or
commit by transaction, otherwise its keys lapse until it does.

## 4. Consensus: votes, approvals, certificates

Paper 5.4, definitions 59 to 65. Crates: `votor`, `votor-messages`,
`bls-sigverify`.

- **Votes** carry an Ax proof over the payload BLS used to sign. No BLS
  signature is on the wire (`VOTES_CARRY_BLS = false`). A block vote is 1,005
  bytes, a skip or finalize vote 45 bytes.
- **Admission.** A received vote is kept only if its Ax proof verifies against
  the sender's key table (`bls_sigverifier.rs`, `keep_vote`).
- **Certificates are local events** (definition 59). The pool ignores
  certificates from other nodes, does not broadcast its own, and blocks carry
  none. Every aggregate verification returns `NotAccepted`.
- **Approvals** (definition 60): `Approval::{Notarize(block),
  NotarizeFallback(block), Skip(slot)}`, signed with Ax only. Finalization has
  no approval.
- **Weak cert** (61): the vote threshold is met, or approvals from 20% of stake
  are seen. Recording one broadcasts the matching approval once (62).
- **Strong cert** (63): approvals from 60% of stake. ParentReady comes only
  from strong certs (64).
- **Timeout** (65): `DELTA_TIMEOUT` grows by one `DELTA`, 400 ms to 650 ms.
- **Standstill:** a stalled node re-sends its votes and its approvals, and no
  certificate.
- A fast-finalization cert counts as a weak notarization cert, since the same
  votes meet that threshold.

Consensus message tags added: 14 key chunk, 15 approval, 16 block commitment.
Tag 13 is unused. The per-peer send budget is 12 packets per slot.

**Catching up (ours).** Upstream bounds the slots it admits votes for and
relies on certificates from peers to move a lagging node forward. Without
certificate messages, the window also follows the highest slot the node has
finalized itself, and moves when validators with 60% of stake are seen voting
at or beyond some slot (one verified signature per validator is remembered).

**Non-voting nodes.** A validator also pushes its votes, approvals and key
chunks to up to 64 non-voting nodes it sees in gossip. They run the same
verifier and pool and form certificates locally.

## 5. Block commitment

Paper 5.3, definition 53.

- The leader's **block commitment** is its own notarization vote for the block,
  with its Ax signature.
- **Relays:** 64 relay positions per slot, sampled as in section 6 below.
  A copy of the commitment is the leader's vote arriving directly or a relay's
  forward (`BlockCommitment { block, ax }`, tag 16). A valid copy covers the
  positions its sender holds, plus this node's own.
- A block is **ready** at 32 covered positions. Only then may the voting loop
  notarize it. The leader of a slot needs no commitment for its own block.
- A node that holds a position forwards the commitment to everyone once.
- A valid commitment for a **second block** of the slot is equivocation: the
  node skips the leader's window and stores an `EquivocationProof`.
- **Repair:** a block whose commitment is ready but which is not complete in
  the blockstore 400 ms later is requested by hash.

## 6. Block dissemination

Paper 2.2, 5.3, 6.1. Crates: `turbine`, `ledger`, `votor-transport`.
Everything here applies when Alpenglow is enabled; TowerBFT keeps Turbine and
signed shreds.

**Fragment authentication.** The 64 bytes at the start of a shred, upstream
the leader's signature, carry `32-byte tag | 32-byte sender identity`. The tag
is keyed BLAKE3 over the domain `agave-fragment-mac-v1` and the shred's Merkle
root, under a key the two nodes share from their vote channel (TLS exporter
label `EXPORTER-agave-fragment-mac-v1`). One tag covers an erasure batch.
Every hop makes its own tag: the leader, each relay, and a repair peer for the
node that asked. The receiver verifies the tag, then blanks the field, so a
stored shred does not depend on who delivered it. Shred size is unchanged.

**Rotor.** A slice is one erasure batch: 32 data and 32 coding shreds, any 32
rebuild it. The leader sends each shred to the relay sampled for its position.
The relay sends it to every node except the leader and itself: next leader
first, then by decreasing stake, nodes without stake last.

**Relay sampling** (definition 75, `ax_sig::relays::sample_relays`): a
validator with at least 1/64 of the stake gets floor(share x 64) positions
outright; the remaining stake is laid out in a random order of validators and
cut into the remaining bins of equal stake; one validator is drawn from each
bin by its stake inside the bin. Integer arithmetic, randomness from
SHA-256(seed, counter). The 64 positions are then shuffled (**ours**).

**Sender check.** A shred is kept only if its tag verifies and its sender is
the slot's leader or the shred's relay. Repaired shreds are exempt.

**Predominant root** (`PredominantRootFilter`): shreds of a batch are held,
grouped by Merkle root, until one group has 32 shreds or 200 ms pass; then
only that root passes.

Limits: a relay sends n - 2 packets per shred, each with its own tag, which is
not measured beyond 5 nodes. The XDP retransmit path shares one payload between
destinations and is not supported. Nothing is sent to a node before the vote
connection to it is up; such shreds are recovered by repair.

## 7. Channels

Paper 5.7 names ML-KEM-768 and a minimum of AES-192 and specifies no handshake.
The handshake details are **ours**. Crates: `tls-utils`, `votor-transport`,
`streamer`, `quic-client`, `tpu-client-next`.

- **Key exchange:** TLS 1.3 with the group `MLKEM768` only (code point 0x0201,
  not the X25519 hybrid). `tls-utils/src/mlkem.rs` adapts the RustCrypto
  `ml-kem` crate to rustls.
- **Cipher:** `TLS13_AES_256_GCM_SHA384` only. TLS 1.3 has no AES-192 suite.
- All QUIC configs come from `tls-utils/src/crypto_provider.rs`, so this covers
  vote transport, transaction ingest and forwarding.
- **Certificate:** rustls has no Falcon certificates. A node presents a
  throwaway certificate (a fresh Ed25519 key) that only names its identity.
- **Channel proof:** after the handshake the dialer signs the session's TLS
  exporter (label `EXPORTER-agave-channel-auth-v1`) and its identity with its
  Falcon identity key, domain `agave-channel-auth-v1`, and sends
  `"AXCHAUT2" | public key (897) | signature (666)` on a unidirectional
  stream. It is valid if the key hashes to the claimed identity. The exporter
  is unique to the session, so a relayed handshake cannot reuse the proof.
- **Vote transport:** every listed peer must prove itself before any datagram
  is read; otherwise the connection is closed.
- **Transaction ingest:** a client claiming a staked identity must send the
  proof as its first stream, or it is served as an unstaked client.

Limits: one direction only; the dialer gets no post-quantum proof of whom it
dialed. Stock clients and upstream nodes cannot connect; they offer X25519.

## 8. Node identity, gossip and repair

Not in the paper; **ours**. Crates: `vendor/solana-keypair`, `gossip`,
`core/src/repair`.

- **Identity.** A node's identity is the address of a Falcon-512 key, the same
  rule as accounts. `Keypair::new_falcon()` generates the pair from 32 secret
  bytes; the stored form is 64 bytes, `secret | address`, so key files and the
  32-byte identity everywhere keep their shape.
- `sign_message` on a Falcon pair returns 64 derived bytes that verify against
  nothing. Use `keypair.falcon().sign(domain, message)` for a signature and
  `derive_secret(label)` to derive keys.
- **Gossip signatures** are Falcon (`NodeSignature`, 8 + 666 bytes). Domains:
  `agave-gossip-crds-v1`, `agave-ping-v1`, `agave-pong-v1`,
  `agave-gossip-prune-v1`, `agave-repair-request-v1`.
- **Key distribution.** A key and a signature do not fit one 1,232-byte packet.
  The record `CrdsData::IdentityKey { from, wallclock, public_key }` carries no
  signature and is valid exactly if the key hashes to `from`. A node puts its
  key record in front of what it first sends to an address. A message whose
  signer's key is unknown waits up to 3 s, and `Protocol::KeyRequest` asks the
  delivering peer for the key.
- **Key cache:** announced keys (4,096) cannot evict keys that have verified a
  signature (8,192).
- **Sizes:** `MAX_CRDS_OBJECT_SIZE` 928 to 318, prune 32 to 13 origins,
  pull-response budget 1,024 to 5,120 bytes per staked node per 100 ms.
- **Repair** requests are followed by a Falcon signature; the header keeps its
  64-byte field, zeroed. A batch is signed on all cores, because a Falcon
  signature takes about 0.6 ms in a dev build.

## 9. Key registry program

`programs/ax-keys`, program id `AxKeys1111111111111111111111111111111111111`.
Instruction encoding is in `ax_sig::finality::registry`.

| Tag | Instruction | Signer | What it does |
|---|---|---|---|
| 0 | `CommitKeyRoot { period, root }` | The vote account's node | Records a key root, by the rule of section 3 |
| 2 | `ReportNotarization { slot, shred_version, block_id, signer }` | Anyone | Reports one notarization vote as evidence (section 10) |
| 3 | `RegisterKeys` | The vote account's node | Turns a freshly created account into an empty key roots account |

Tag 1 was removed when node identities became key hashes.

**A validator that was not in genesis** registers with its own transactions:
vote account, key roots account (`CreateAccountWithSeed`, then `RegisterKeys`),
roots for the next four key periods, then a delegated stake account.
`pq-wallet register-validator` does all four. Such a validator has no key table
on chain; peers get its tables in chunks and check them against its roots.

## 10. Slashing

The paper calls two commitments for one slot "a slashable offense" and defines
nothing further. The rule is **ours**, after SIMD-0204 (evidence on chain) and
SIMD-0212 (penalty; that proposal was withdrawn).

- **Offense:** two notarization votes by one validator for different blocks of
  one slot. Skip and finalize conflicts are not covered.
- **Report:** one vote per transaction, each with its one-time key and Merkle
  path; two do not fit 4,096 bytes. The first is held as pending, a second for
  another block records the offense. The program checks each vote against the
  validator's key root on chain.
- **Window:** while the root of the vote's key period is on chain, that is
  during that period and the next.
- **Penalty:** at the Agave epoch boundary, before the new epoch's stakes are
  computed. With weight 10 per offense, `TSS` the offending stake times weight,
  `NC_line` the stake of the smallest validator in the smallest set holding
  more than a third of the stake, and `TS` the total:
  `slash = min(1, (3 * max(0, TSS - NC_line) / TS)^2)`. Every stake account
  delegated to an offending vote account loses that share; the lamports are
  burned.

Limits: a lone small offender is not slashed. With few validators the outcome
is coarse. An offender can escape by unstaking if nobody reports in the epoch
of the offense. Nodes store proofs but someone has to run
`pq-wallet report-equivocation`.

## 11. Finalization proofs

Paper 5.7. Code: `ax-sig/src/finality.rs`, which depends on nothing else, so a
light client can use it.

A `FinalizationProof` holds `slot`, `block_id`, `shred_version` and lists of
signer proofs. Each signer proof is the vote account, the one-time signature,
the one-time public key and its Merkle path to the validator's key root on
chain. `verify` accepts three forms:

| Form | Needs |
|---|---|
| Fast | Notarization votes from 80% of stake |
| Slow | Notarization votes from 60% and finalization votes from 60% |
| Compact | Notarization approvals from 20% and finalization votes from 60% |

Sizes at 18,000-slot periods: about 1,468 bytes per notarization vote and 540
bytes per finalization vote. At 1,500 validators a fast proof is about 1.8 MB.

Every node, voting or not, collects verified votes and keeps the smallest proof
for the newest finalized block.

RPC:

- `getFinalizationProof` returns `{slot, blockId, notarizeVotes,
  notarizeApprovals, finalizeVotes, proof}` or `null`.
- `getEquivocationProofs` returns `[{slot, validator, firstBlockId,
  secondBlockId, proof}]`.

`pq-wallet verify-finality` and `verify-equivocation` check them against the
key roots on chain. The wallet takes stakes and roots from the node that gave
the proof; a real light client must anchor those in state it already trusts.

## 12. Vote accounts and vote credits

- The 48-byte `bls_pubkey_compressed` field of the vote state holds a **voter
  key tag**: `0x00 | SHA-256("agave-voter-key-id-v1" | vote account) | 15 zero
  bytes`. It is not a key. It marks the account as taking part in consensus. A
  compressed BLS12-381 key always has its top bit set, so a tag cannot be read
  as a key. The vote program accepts exactly the tag and refuses a real BLS key.
- **Vote credits (ours).** Upstream pays vote rewards from reward certificates
  in the footer, which are BLS aggregates. Here the footer fields carry the
  leader's attestation of who voted: bitmaps over the validator ranking with a
  placeholder where the aggregate was. Replay credits the validators named. A
  leader can credit a validator that did not vote; credits are shares of a
  fixed amount per epoch, so that moves rewards and creates no money.

## 13. Restart safety

- **Used one-time keys.** A one-time key that signs two messages leaks enough
  to forge others. The signer appends a record to
  `<ledger>/ax-used-keys-<vote account>.bin` and flushes it before it returns a
  signature. If that fails the vote is refused. Without a usable journal the
  validator does not vote.
- **Received key tables** are saved under `<ledger>/ax-peer-keys/` and read
  back after a start only if they hash to the root on chain.

## 14. Environment variables and counters

| Variable | Effect |
|---|---|
| `AX_GENESIS_KEY_PERIOD_SLOTS` | Key period length written into new genesis configs. Default 18,000. Use 512 for unit suites |
| `AX_DISABLE_FOOTER_KEY_ROOTS` | A leader commits no key root in its own blocks. For exercising the transaction path |
| `AX_OFFLINE_VALIDATOR_STAKE_SOL` | Test validator: add a second staked validator that never runs |
| `PQ_TARGET_DIR` | Build output directory of `pq-wallet/build.sh`. Default `/tmp/agave-pq-target` |
| `PQ_DEMO_PORT_BASE` | First port the demo scripts use. Default 38000 (slashing demo 39000) |

Process-wide counters that the cluster tests read:

| Crate | Counters |
|---|---|
| `agave_bls_sigverify::bls_sigverifier` | `AX_VOTES_ACCEPTED`, `AX_VOTES_REJECTED`, `AX_KEY_TABLES_INSTALLED`, `AX_KEY_TABLES_RESTORED`, `AX_KEY_ROOTS_TRUSTED`, `AX_KEY_MESSAGES_REJECTED`, `AX_KEY_MESSAGES_OUT_OF_ORDER`, `VOTE_WINDOW_MOVED_BY_STAKE`, `COMMITMENT_COPIES_ACCEPTED`, `COMMITMENT_COPIES_REJECTED`, `COMMITMENTS_READY`, `COMMITMENTS_FORWARDED`, `COMMITMENT_CONFLICTS`, `BLS_CERTIFICATES_IGNORED` |
| `solana_runtime::ax_keys` | `AX_KEY_ROOTS_RECORDED`, `SLASHED_LAMPORTS` |
| `agave_votor` | `COMMITMENT_REPAIRS_REQUESTED`, `LEADER_EQUIVOCATIONS`, `CERTIFICATES_IGNORED` |
| `agave_votor_transport` | `CHANNEL_PROOFS_VERIFIED`, `CHANNEL_PROOFS_REJECTED`, `CHANNEL_PROOFS_MISSING`; `wire_stats` (messages, datagrams and UDP bytes sent, off unless `MEASURE` is set) |
| `solana_turbine::fragment_auth` | `FRAGMENTS_SENT`, `FRAGMENTS_AUTHENTICATED`, `FRAGMENTS_WITH_BAD_TAG`, `FRAGMENTS_FROM_UNKNOWN_SENDER`, `FRAGMENTS_FROM_WRONG_SENDER`, `FRAGMENTS_NOT_SENT_NO_KEY` |
| `solana_turbine::cluster_nodes` | `ROTOR_SHREDS_SENT_TO_RELAY`, `ROTOR_SHREDS_LEADER_WAS_RELAY`, `ROTOR_SHREDS_RELAYED`, `ROTOR_SHREDS_NOT_RELAYED` |
| `solana_streamer` | `INGEST_IDENTITIES_PROVEN`, `INGEST_IDENTITIES_UNPROVEN` |
