//! Proof of concept: Ax (hash-based, post-quantum) signatures on Alpenglow
//! votes, after section 5.2 of the Alpenglow white paper v1.2.
//!
//! Every vote a validator sends carries an Ax proof next to its BLS
//! signature. Receivers check the proof against the sender's table of
//! one-time public values and drop the vote if it fails.
//!
//! What this stage does **not** change: certificates are still BLS
//! aggregates, and the key table comes from a genesis account instead of the
//! per-epoch exchange the paper describes. See `KNOWHOW.md`.

pub use agave_ax_sig::{
    finality, relays,
    rotation::{
        table_root, Chunk, KeyTree, PeerKeys, RotationError, ROOTS_AHEAD as KEY_ROOTS_AHEAD,
    },
    votes::{
        config_address, table_header, table_header_slots, voter_key_id, KeyTable, SignError,
        VoteKind, VoteSigner, DEFAULT_KEY_TABLE_SLOTS,
    },
};
use {
    crate::{vote::Vote, wire::get_vote_payload_to_sign},
    solana_pubkey::Pubkey,
};

/// PoC, after the white paper v1.2, section 5.4: votes carry an Ax
/// signature and nothing else. With this off, no BLS signature is created,
/// sent or verified for a vote; the fields that used to hold one carry a
/// placeholder (the identity point) so Agave's vote-counting code keeps its
/// shape.
pub const VOTES_CARRY_BLS: bool = false;

/// A validator derives its Ax seed by signing this message with its
/// authorized voter key, the same way its BLS key is derived.
pub const AX_SEED_DERIVE_MESSAGE: &[u8] = agave_ax_sig::votes::SEED_DERIVE_MESSAGE;

/// Owner of the accounts that hold validators' key tables.
pub mod key_table_owner {
    solana_pubkey::declare_id!("AxKeys1111111111111111111111111111111111111");
}

/// Which family of one-time keys signs this approval.
pub fn approval_kind(approval: &crate::approval::Approval) -> VoteKind {
    use crate::approval::Approval;
    match approval {
        Approval::Notarize(_) => VoteKind::NotarizeApproval,
        Approval::NotarizeFallback(_) => VoteKind::NotarizeFallbackApproval,
        Approval::Skip(_) => VoteKind::SkipApproval,
    }
}

/// The Ax proof to attach to `approval`.
pub fn sign_approval(
    signer: &VoteSigner,
    approval: crate::approval::Approval,
    shred_version: u16,
) -> Result<Vec<u8>, SignError> {
    signer.sign_vote(
        approval_kind(&approval),
        approval.slot(),
        &approval.payload_to_sign(shred_version),
    )
}

/// Checks the Ax proof that arrived with an approval.
pub fn verify_approval_with_peer_keys(
    keys: &PeerKeys,
    approval: crate::approval::Approval,
    shred_version: u16,
    proof: &[u8],
) -> bool {
    keys.verify_vote(
        approval_kind(&approval),
        approval.slot(),
        &approval.payload_to_sign(shred_version),
        proof,
    )
}

/// PoC (white paper 5.7): hands a vote whose Ax proof has been verified to
/// `node`'s finalization proof collector. Only notarization and finalization
/// votes prove finality. `key_proof` returns the signer's one-time public
/// value and its Merkle path to the on-chain root, given the slot and key
/// index; a vote for which it has none is left out of proofs.
#[allow(clippy::too_many_arguments)]
pub fn note_vote_for_finality_proof(
    node: &Pubkey,
    vote_account: &Pubkey,
    stake: u64,
    total_stake: u64,
    vote: &Vote,
    shred_version: u16,
    proof: &[u8],
    key_proof: impl FnOnce(u64, u8) -> Option<([u8; 24], Vec<[u8; 24]>)>,
) {
    if !matches!(vote, Vote::Notarize(_) | Vote::Finalize(_)) {
        return;
    }
    let Some(&key_index) = proof.first() else {
        return;
    };
    let Some((key, path)) = key_proof(vote.slot(), key_index) else {
        return;
    };
    let signer = finality::SignerProof {
        validator: vote_account.to_bytes(),
        proof: proof.to_vec(),
        key,
        path,
    };
    let collector = finality::collector_for(&node.to_bytes());
    let mut collector = collector.lock().unwrap();
    match vote {
        Vote::Notarize(notarize) => collector.add_notarize(
            notarize.block.slot,
            notarize.block.block_id.to_bytes(),
            shred_version,
            stake,
            total_stake,
            signer,
        ),
        _ => collector.add_finalize(vote.slot(), stake, total_stake, signer),
    }
}

/// PoC (white paper 5.7): hands a notarization approval whose Ax proof has
/// been verified to `node`'s finalization proof collector, for the compact
/// form of the proof. Other approvals are of no use there.
#[allow(clippy::too_many_arguments)]
pub fn note_approval_for_finality_proof(
    node: &Pubkey,
    vote_account: &Pubkey,
    stake: u64,
    total_stake: u64,
    approval: &crate::approval::Approval,
    shred_version: u16,
    proof: &[u8],
    key_proof: impl FnOnce(u64, u8) -> Option<([u8; 24], Vec<[u8; 24]>)>,
) {
    let crate::approval::Approval::Notarize(block) = approval else {
        return;
    };
    let Some(&key_index) = proof.first() else {
        return;
    };
    let Some((key, path)) = key_proof(block.slot, key_index) else {
        return;
    };
    finality::collector_for(&node.to_bytes())
        .lock()
        .unwrap()
        .add_approval(
            block.slot,
            block.block_id.to_bytes(),
            shred_version,
            stake,
            total_stake,
            finality::SignerProof {
                validator: vote_account.to_bytes(),
                proof: proof.to_vec(),
                key,
                path,
            },
        );
}

/// Which family of one-time keys signs this vote.
pub fn vote_kind(vote: &Vote) -> VoteKind {
    match vote {
        Vote::Notarize(_) => VoteKind::Notarize,
        Vote::NotarizeFallback(_) => VoteKind::NotarizeFallback,
        Vote::Genesis(_) => VoteKind::Genesis,
        Vote::Skip(_) => VoteKind::Skip,
        Vote::SkipFallback(_) => VoteKind::SkipFallback,
        Vote::Finalize(_) => VoteKind::Finalize,
    }
}

/// The seed of a validator's one-time vote keys. `voter_secret` is what
/// the authorized voter's key pair derives for the label
/// [`AX_SEED_DERIVE_MESSAGE`] (`Keypair::derive_secret`).
///
/// PoC: upstream derives such keys from an Ed25519 signature over a fixed
/// message. That needs a deterministic signature scheme, and an
/// elliptic-curve one at that; a hash of the key pair's secret bytes needs
/// neither.
pub fn seed_from_voter_secret(voter_secret: &[u8; 32]) -> [u8; 32] {
    agave_ax_sig::votes::seed_from_secret(voter_secret)
}

/// The signer for `vote_account`. `period_slots` is the cluster's key period
/// length, fixed at genesis.
pub fn new_signer(seed: [u8; 32], vote_account: &Pubkey, period_slots: u32) -> VoteSigner {
    VoteSigner::new(seed, vote_account.to_bytes(), period_slots)
}

/// Key table chunks a validator sends per slot on top of its votes. At two
/// per slot an 18,000-slot table (7,800 chunks) is sent about 4.6 times over
/// one key period, and one copy takes 3,900 slots. The white paper counts
/// each table once (5.36 MB per epoch, 298 bytes per slot and peer). The
/// rate was tried at one per slot on 2026-12-07: validators restarted late
/// in a key period then did not have the others' next tables in time, and
/// stopped finalizing at the rotation until the tables were re-sent. A
/// lower rate needs receivers that can ask for what they miss.
pub const KEY_CHUNKS_PER_SLOT: usize = 2;
/// Chunks of the current period's table re-sent per slot, for nodes that
/// connected too late to get it beforehand.
pub const CURRENT_KEY_CHUNKS_PER_SLOT: usize = 1;
/// Datagrams per slot that key distribution adds.
pub const KEY_PACKETS_PER_SLOT: usize = KEY_CHUNKS_PER_SLOT + CURRENT_KEY_CHUNKS_PER_SLOT;

/// Address of the account holding the key table of `vote_account`.
pub fn key_table_address(vote_account: &Pubkey) -> Pubkey {
    Pubkey::new_from_array(agave_ax_sig::votes::key_table_address(
        &vote_account.to_bytes(),
    ))
}

/// The Ax proof to attach to `vote`.
pub fn sign_vote(signer: &VoteSigner, vote: Vote, shred_version: u16) -> Result<Vec<u8>, SignError> {
    signer.sign_vote(
        vote_kind(&vote),
        vote.slot(),
        &get_vote_payload_to_sign(vote, shred_version),
    )
}

/// Checks the Ax proof that arrived with `vote` against a single key table.
pub fn verify_vote(
    table: &KeyTable,
    vote_account: &Pubkey,
    vote: Vote,
    shred_version: u16,
    proof: &[u8],
) -> bool {
    table.verify_vote(
        &vote_account.to_bytes(),
        vote_kind(&vote),
        vote.slot(),
        &get_vote_payload_to_sign(vote, shred_version),
        proof,
    )
}

/// Checks the Ax proof that arrived with `vote`, using whichever of the
/// sender's key tables covers the vote's slot.
pub fn verify_vote_with_peer_keys(
    keys: &PeerKeys,
    vote: Vote,
    shred_version: u16,
    proof: &[u8],
) -> bool {
    keys.verify_vote(
        vote_kind(&vote),
        vote.slot(),
        &get_vote_payload_to_sign(vote, shred_version),
        proof,
    )
}

#[cfg(test)]
mod tests {
    use {
        super::*,
        crate::{
            consensus_message::{Block, VoteMessage},
            unverified_vote_message::DecodedWireConsensusMessage,
            wire::VersionedWireConsensusMessage,
        },
        solana_bls_signatures::{keypair::Keypair as BLSKeypair, signature::SignatureAffine},
        solana_hash::Hash,
        std::num::NonZero,
    };

    fn block(slot: u64, id: u8) -> Block {
        Block {
            slot,
            block_id: Hash::new_from_array([id; 32]),
        }
    }

    #[test]
    fn every_vote_type_round_trips_over_the_wire_within_one_datagram() {
        let vote_account = Pubkey::new_from_array([5; 32]);
        let signer = VoteSigner::new([9; 32], vote_account.to_bytes(), 32);
        let table = signer.key_table(0);
        let shred_version = 4242;
        let bls = BLSKeypair::new();

        for vote in [
            Vote::new_notarization_vote(block(3, 1)),
            Vote::new_notarization_fallback_vote(block(3, 2)),
            Vote::new_genesis_vote(block(3, 3)),
            Vote::new_skip_vote(3),
            Vote::new_skip_fallback_vote(3),
            Vote::new_finalization_vote(3),
        ] {
            let payload = get_vote_payload_to_sign(vote, shred_version);
            let message = VoteMessage {
                ax: sign_vote(&signer, vote, shred_version).unwrap(),
                vote,
                signature: SignatureAffine::from(bls.sign(&payload)),
                rank: 0,
                stake: NonZero::new(1).unwrap(),
            };
            let wire = wincode::serialize(&VersionedWireConsensusMessage::new_from_vote(
                message,
                shred_version,
            ))
            .unwrap();
            // The consensus transport sends QUIC datagrams with a 1,280-byte MTU.
            // The paper budgets 1,160 bytes for a vote that carries Ax alone;
            // this prototype also still carries the 192-byte BLS signature.
            // Votes carry Ax only, so they must fit the paper's budget.
            let budget = if vote_kind(&vote).is_zero_bit() { 100 } else { 1_160 };
            assert!(wire.len() <= budget, "{vote:?} is {} bytes", wire.len());
            println!("{:?}: {} bytes on the wire", vote_kind(&vote), wire.len());

            let decoded = VersionedWireConsensusMessage::deserialize_with_expected_shred_version(
                &wire[..],
                // Same limits the validator applies to incoming packets.
                wincode::config::Configuration::default().with_preallocation_size_limit::<1232>(),
                shred_version,
            )
            .unwrap();
            let DecodedWireConsensusMessage::Vote(received) = DecodedWireConsensusMessage::new(decoded)
            else {
                panic!("expected a vote");
            };
            assert_eq!(received.vote, vote);
            assert!(verify_vote(&table, &vote_account, received.vote, shred_version, &received.ax));
            // A different cluster (shred version) or validator must not accept it.
            let other = Pubkey::new_from_array([6; 32]);
            assert!(!verify_vote(&table, &other, received.vote, shred_version, &received.ax));
            assert!(!verify_vote(&table, &vote_account, received.vote, shred_version, &[]));
            if !vote_kind(&vote).is_zero_bit() {
                assert!(!verify_vote(&table, &vote_account, received.vote, shred_version + 1, &received.ax));
            }
        }
    }

    #[test]
    fn finality_proofs_use_the_bytes_validators_sign() {
        let block = crate::consensus_message::Block {
            slot: 77,
            block_id: solana_hash::Hash::new_from_array([9; 32]),
        };
        assert_eq!(
            finality::notarize_message(77, &[9; 32], 513),
            get_vote_payload_to_sign(Vote::new_notarization_vote(block), 513)
        );
        assert_eq!(
            finality::notarize_approval_message(77, &[9; 32], 513),
            crate::approval::Approval::Notarize(block).payload_to_sign(513)
        );
    }

    #[test]
    fn verified_votes_become_a_finality_proof() {
        let node = Pubkey::new_from_array([0xa7; 32]);
        let block = crate::consensus_message::Block {
            slot: 3,
            block_id: solana_hash::Hash::new_from_array([4; 32]),
        };
        let vote = Vote::new_notarization_vote(block);
        let mut roots = std::collections::HashMap::new();
        for i in 0..5u8 {
            let vote_account = Pubkey::new_from_array([i + 1; 32]);
            let signer = VoteSigner::new([i + 50; 32], vote_account.to_bytes(), 8);
            let mut peer = PeerKeys::new(vote_account.to_bytes(), signer.key_table(0));
            roots.insert(vote_account.to_bytes(), table_root(&signer.key_table(0)));
            let proof = sign_vote(&signer, vote, 7).unwrap();
            // A skip vote is ignored; the fourth notarization vote makes 80%.
            let skip = Vote::new_skip_vote(3);
            let skip_proof = sign_vote(&signer, skip, 7).unwrap();
            note_vote_for_finality_proof(&node, &vote_account, 20, 100, &skip, 7, &skip_proof, |_, _| {
                panic!("no key proof is needed for a skip vote")
            });
            let collector = finality::collector_for(&node.to_bytes());
            assert_eq!(collector.lock().unwrap().latest().is_some(), i >= 4);
            note_vote_for_finality_proof(&node, &vote_account, 20, 100, &vote, 7, &proof, |slot, key| {
                peer.key_proof(slot, key)
            });
            assert_eq!(collector.lock().unwrap().latest().is_some(), i >= 3);
        }
        let proof = finality::collector_for(&node.to_bytes()).lock().unwrap().latest().unwrap();
        assert_eq!((proof.slot, proof.block_id, proof.notarize.len()), (3, [4; 32], 4));
        assert_eq!(
            finality::verify(&proof, 8, 100, |account| roots.get(account).map(|root| (20, *root))),
            Ok(finality::Finality::Fast { notarize_stake: 80 })
        );
    }

    #[test]
    fn key_chunks_round_trip_within_one_datagram() {
        let vote_account = Pubkey::new_from_array([5; 32]);
        // The default (paper) epoch length gives the longest Merkle paths.
        let signer = VoteSigner::new([9; 32], vote_account.to_bytes(), DEFAULT_KEY_TABLE_SLOTS);
        let mut peer = PeerKeys::new(vote_account.to_bytes(), signer.key_table(0));
        let (period, root) = loop {
            if let Some(root) = signer.next_root(0) {
                break root;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        };
        // The root comes from the chain, not from a message.
        peer.on_trusted_root(period, root);
        let config = wincode::config::Configuration::default().with_preallocation_size_limit::<1232>();
        let shred_version = 7;
        for chunk in signer.distribution(0, KEY_CHUNKS_PER_SLOT) {
            let wire = wincode::serialize(&VersionedWireConsensusMessage::new_ax_key_chunk(
                chunk.clone(),
                shred_version,
            ))
            .unwrap();
            println!("key chunk: {} bytes on the wire", wire.len());
            assert!(wire.len() <= 1_160);
            let decoded = VersionedWireConsensusMessage::deserialize_with_expected_shred_version(
                &wire[..],
                config,
                shred_version,
            )
            .unwrap();
            let DecodedWireConsensusMessage::AxKeyChunk(received) =
                DecodedWireConsensusMessage::new(decoded)
            else {
                panic!("expected a key chunk");
            };
            assert_eq!(received, chunk);
            assert_eq!(peer.on_chunk(&received), Ok(None));
        }
    }

    #[test]
    fn a_vote_for_another_block_does_not_verify() {
        let vote_account = Pubkey::new_from_array([5; 32]);
        let signer = VoteSigner::new([9; 32], vote_account.to_bytes(), 32);
        let table = signer.key_table(0);
        let proof = sign_vote(&signer, Vote::new_notarization_vote(block(4, 1)), 1).unwrap();
        assert!(!verify_vote(&table, &vote_account, Vote::new_notarization_vote(block(4, 2)), 1, &proof));
        // And the signer refuses to notarize a second block in the same slot.
        assert_eq!(
            sign_vote(&signer, Vote::new_notarization_vote(block(4, 2)), 1),
            Err(SignError::KeyAlreadyUsed)
        );
    }
}
