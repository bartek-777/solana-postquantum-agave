use {
    crate::bank::Bank,
    agave_bls_cert_verify::cert_verify::{Error as BlsCertVerifyError, verify_base2},
    agave_votor_messages::{
        consensus_message::Block,
        reward_certificate::{NUM_SLOTS_FOR_REWARD, NotarRewardCertificate, SkipRewardCertificate},
        vote::Vote,
        wire::get_vote_payload_to_sign,
    },
    solana_bls_signatures::BlsError,
    solana_clock::Slot,
    solana_pubkey::Pubkey,
    std::collections::HashSet,
    thiserror::Error,
};

/// Different types of errors that can happen when trying to construct a [`ValidatedRewardCert`].
#[derive(Debug, PartialEq, Eq, Error)]
pub enum Error {
    #[error(
        "skip or notar certs have invalid slot numbers: cur={current_slot}, notar={notar_slot:?}, \
         skip={skip_slot:?}"
    )]
    InvalidSlotNumbers {
        current_slot: Slot,
        notar_slot: Option<Slot>,
        skip_slot: Option<Slot>,
    },
    #[error("rank map unavailable")]
    NoRankMap,
    #[error("bls cert verification failed with {0}")]
    BlsCertVerify(#[from] BlsCertVerifyError),
    #[error("verify signature failed with {0:?}")]
    VerifySig(#[from] BlsError),
}

/// Extracts the slot corresponding to the provided reward certs.
///
/// Returns Ok(None) if no certs were provided.
/// Returns Error if the reward slot is invalid.
fn extract_slot(
    bank: &Bank,
    skip: &Option<SkipRewardCertificate>,
    notar: &Option<NotarRewardCertificate>,
) -> Result<Option<Slot>, Error> {
    let current_slot = bank.slot();
    let slot = match (skip, notar) {
        (None, None) => return Ok(None),
        (Some(s), None) => s.slot,
        (None, Some(n)) => n.slot,
        (Some(s), Some(n)) => {
            if s.slot != n.slot {
                return Err(Error::InvalidSlotNumbers {
                    current_slot,
                    notar_slot: Some(n.slot),
                    skip_slot: Some(s.slot),
                });
            }
            s.slot
        }
    };
    if slot.saturating_add(NUM_SLOTS_FOR_REWARD) != current_slot
        || slot <= bank.get_alpenglow_migration_slot().unwrap_or(slot)
    {
        return Err(Error::InvalidSlotNumbers {
            current_slot: bank.slot(),
            notar_slot: notar.as_ref().map(|c| c.slot),
            skip_slot: skip.as_ref().map(|c| c.slot),
        });
    }
    Ok(Some(slot))
}

/// Struct built by validating incoming reward certs.
/// PoC: vote credits without aggregate signatures (this fork's design; the
/// white paper says nothing about rewards). The leader of slot `s + 8`
/// states in its block footer which validators' notarization and skip votes
/// for slot `s` it received, as bitmaps over the validator ranking. Every
/// validator replaying the block credits exactly those validators, through
/// upstream's vote credit and inflation reward code.
///
/// What this is not: a proof. Upstream's footer carries a BLS aggregate of
/// the votes, so a leader can only credit validators that really voted. A
/// hash-based vote is about 1 kB and cannot be aggregated, so a thousand of
/// them per slot do not fit a block. Here a leader can credit a validator
/// that did not vote, or leave out one that did (that second part a leader
/// can do upstream too). Rewards are shares of a fixed amount per epoch, so
/// wrong credits move rewards between validators and create no new money.
/// A stronger rule (credit only what several successive leaders attest) is
/// possible and not built.
pub const VOTE_ATTESTATIONS: bool = true;

#[derive(Debug, Clone)]
pub struct ValidatedRewardCert {
    /// List of validators that were present in the reward certs.
    validators: HashSet<Pubkey>,
    /// The slot the reward certs refer to
    reward_slot: Slot,
}

impl ValidatedRewardCert {
    /// If validation of the provided reward certs succeeds, returns an instance of [`ValidatedRewardCert`].
    pub fn try_new(
        bank: &Bank,
        shred_version: u16,
        skip: &Option<SkipRewardCertificate>,
        notar: &Option<NotarRewardCertificate>,
    ) -> Result<Option<Self>, Error> {
        let Some(reward_slot) = extract_slot(bank, skip, notar)? else {
            return Ok(None);
        };
        let rank_map = bank
            .epoch_stakes_from_slot(reward_slot)
            .ok_or(Error::NoRankMap)?
            .bls_pubkey_to_rank_map();
        let max_validators = rank_map.len();
        let mut validators = HashSet::with_capacity(max_validators);

        let mut rank_map = |ind: usize| {
            rank_map.get_pubkey_stake_entry(ind).map(|entry| {
                validators.insert(entry.vote_account_pubkey);
                entry.bls_pubkey
            })
        };

        // PoC (white paper 5.4): there is no aggregate signature to check.
        // What a footer carries is the leader's *attestation* of who voted
        // in the reward slot: the bitmaps, with a placeholder where upstream
        // has the aggregate. Every validator named is credited. See
        // [`VOTE_ATTESTATIONS`] for what that does and does not guarantee.
        if !agave_bls_cert_verify::cert_verify::AGGREGATE_SIGNATURES_ACCEPTED {
            let _ = shred_version;
            let bitmaps = skip
                .iter()
                .map(|skip| skip.to_bitmap())
                .chain(notar.iter().map(|notar| notar.bitmap()));
            for bitmap in bitmaps {
                for rank in
                    agave_bls_cert_verify::cert_verify::attested_ranks(bitmap, max_validators)?
                {
                    rank_map(rank).ok_or(BlsCertVerifyError::MissingRank)?;
                }
            }
            if validators.is_empty() {
                return Ok(None);
            }
            return Ok(Some(Self {
                validators,
                reward_slot,
            }));
        }
        if let Some(skip) = skip {
            let vote = Vote::new_skip_vote(skip.slot);
            let payload = get_vote_payload_to_sign(vote, shred_version);
            verify_base2(
                &payload,
                &skip.signature,
                skip.to_bitmap(),
                max_validators,
                &mut rank_map,
                None,
            )?
        }
        if let Some(notar) = notar {
            let vote = Vote::new_notarization_vote(Block {
                slot: notar.slot,
                block_id: notar.block_id,
            });
            let payload = get_vote_payload_to_sign(vote, shred_version);
            verify_base2(
                &payload,
                &notar.signature,
                notar.bitmap(),
                max_validators,
                rank_map,
                None,
            )?
        }
        if validators.is_empty() {
            return Ok(None);
        }
        Ok(Some(Self {
            validators,
            reward_slot,
        }))
    }

    /// Constructs a [`ValidatedRewardCert`] for a block produced locally.
    ///
    /// The leader-side reward certificate builder receives verified votes and
    /// tracks the validator set while aggregating them, so block production
    /// only needs the reward slot and validator set for bank reward
    /// calculation.
    pub fn try_new_for_leader(
        bank: &Bank,
        skip: &Option<SkipRewardCertificate>,
        notar: &Option<NotarRewardCertificate>,
        validators: impl IntoIterator<Item = Pubkey>,
    ) -> Result<Option<Self>, Error> {
        let Some(reward_slot) = extract_slot(bank, skip, notar)? else {
            return Ok(None);
        };
        let validators: HashSet<_> = validators.into_iter().collect();
        if validators.is_empty() {
            return Ok(None);
        }
        Ok(Some(Self {
            validators,
            reward_slot,
        }))
    }

    pub(crate) fn slot(&self) -> Slot {
        self.reward_slot
    }

    pub(crate) fn validators(&self) -> &HashSet<Pubkey> {
        &self.validators
    }

    #[cfg(test)]
    pub(crate) fn new_for_tests(reward_slot: Slot, validators: Vec<Pubkey>) -> Self {
        let validators = validators.into_iter().collect();
        Self {
            reward_slot,
            validators,
        }
    }
}

#[cfg(test)]
mod tests {
    use {
        super::*,
        crate::genesis_utils::{
            ValidatorVoteKeypairs, create_genesis_config_with_alpenglow_vote_accounts,
        },
        agave_votor_messages::{
            certificate::{CertSignature, GenesisCert},
            consensus_message::VoteMessage,
        },
        bitvec::vec::BitVec,
        rand::Rng,
        solana_bls_signatures::{
            BLS_SIGNATURE_AFFINE_SIZE, BLS_SIGNATURE_COMPRESSED_SIZE, Keypair as BlsKeypair,
            Signature as BLSSignature, SignatureCompressed as BlsSignatureCompressed,
            SignatureProjective, pubkey::PubkeyCompressed as BLSPubkeyCompressed,
        },
        solana_hash::Hash,
        solana_leader_schedule::SlotLeader,
        solana_signer_store::encode_base2,
        std::{collections::HashMap, num::NonZero},
    };

    fn new_vote_msg(
        vote: Vote,
        rank: usize,
        keypair: &BlsKeypair,
        shred_version: u16,
    ) -> VoteMessage {
        let payload = get_vote_payload_to_sign(vote, shred_version);
        let signature = keypair.sign(&payload).into();
        VoteMessage {
            ax: Vec::new(),
            vote,
            signature,
            rank: rank.try_into().unwrap(),
            stake: NonZero::new(123).unwrap(),
        }
    }

    fn build_sig_bitmap(votes: &[VoteMessage]) -> (BlsSignatureCompressed, Vec<u8>) {
        let max_rank = votes.last().unwrap().rank;
        let mut signature = SignatureProjective::identity();
        let mut bitvec = BitVec::repeat(false, (max_rank + 1) as usize);
        for vote in votes {
            signature
                .aggregate_with(std::iter::once(&vote.signature))
                .unwrap();
            bitvec.set(vote.rank as usize, true);
        }
        (
            BLSSignature::from(signature).try_into().unwrap(),
            encode_base2(&bitvec).unwrap(),
        )
    }

    #[test]
    fn test_extract_slot_rejects_tower_slots() {
        let migration_slot = 1;
        let validator_keypairs = [ValidatorVoteKeypairs::new_rand()];
        let genesis = create_genesis_config_with_alpenglow_vote_accounts(
            1_000_000_000,
            &validator_keypairs,
            vec![100],
        );
        let (root_bank, _bank_forks) =
            Bank::new_for_tests(&genesis.genesis_config).wrap_with_bank_forks_for_tests();
        let genesis_cert = GenesisCert {
            block: Block::new_unique(migration_slot),
            signature: CertSignature {
                signature: BLSSignature([0; BLS_SIGNATURE_AFFINE_SIZE]),
                bitmap: vec![],
            },
        };

        for reward_slot in [migration_slot - 1, migration_slot, migration_slot + 1] {
            let bank = Bank::new_from_parent(
                root_bank.clone(),
                SlotLeader::default(),
                reward_slot + NUM_SLOTS_FOR_REWARD,
            );
            bank.set_alpenglow_genesis_certificate(&genesis_cert);
            let skip = Some(
                SkipRewardCertificate::try_new(
                    reward_slot,
                    BlsSignatureCompressed([0; BLS_SIGNATURE_COMPRESSED_SIZE]),
                    vec![],
                )
                .unwrap(),
            );

            let result = extract_slot(&bank, &skip, &None);
            if reward_slot <= migration_slot {
                assert_eq!(
                    result,
                    Err(Error::InvalidSlotNumbers {
                        current_slot: bank.slot(),
                        notar_slot: None,
                        skip_slot: Some(reward_slot),
                    })
                );
            } else {
                assert_eq!(result, Ok(Some(reward_slot)));
            }
        }
    }

    /// PoC: the footer's reward fields are a leader's attestation. The
    /// validators its bitmaps name are credited, whatever stands in the
    /// signature field; a bitmap that names a rank beyond the validator set
    /// or is not a bitmap fails the block.
    #[test]
    fn attested_voters_are_credited_without_a_signature() {
        let reward_slot = 1;
        let bank_slot = reward_slot + NUM_SLOTS_FOR_REWARD;
        let num_validators = 8;
        let validator_keypairs = (0..num_validators)
            .map(|_| ValidatorVoteKeypairs::new_rand())
            .collect::<Vec<_>>();
        let genesis = create_genesis_config_with_alpenglow_vote_accounts(
            1_000_000_000,
            &validator_keypairs,
            vec![100; validator_keypairs.len()],
        );
        let (bank, _bank_forks) =
            Bank::new_for_tests(&genesis.genesis_config).wrap_with_bank_forks_for_tests();
        let bank = Bank::new_from_parent(bank, SlotLeader::default(), bank_slot);
        let rank_map = bank
            .epoch_stakes_from_slot(reward_slot)
            .unwrap()
            .bls_pubkey_to_rank_map();
        let vote_account =
            |rank: usize| rank_map.get_pubkey_stake_entry(rank).unwrap().vote_account_pubkey;
        let bitmap = |ranks: &[usize], len: usize| {
            let mut bits = BitVec::<u8, bitvec::order::Lsb0>::repeat(false, len);
            for rank in ranks {
                bits.set(*rank, true);
            }
            encode_base2(&bits).unwrap()
        };
        // No signature at all: the field holds zeros.
        let nothing = BlsSignatureCompressed([0; BLS_SIGNATURE_COMPRESSED_SIZE]);
        let notar = NotarRewardCertificate::try_new(
            reward_slot,
            Hash::new_unique(),
            nothing,
            bitmap(&[0, 1, 2, 4], num_validators),
        )
        .unwrap();
        let skip =
            SkipRewardCertificate::try_new(reward_slot, nothing, bitmap(&[6], num_validators))
                .unwrap();
        let credited = ValidatedRewardCert::try_new(&bank, 7, &Some(skip), &Some(notar.clone()))
            .unwrap()
            .unwrap();
        let expected: HashSet<Pubkey> = [0, 1, 2, 4, 6].into_iter().map(vote_account).collect();
        assert_eq!(credited.validators, expected);
        assert_eq!(credited.reward_slot, reward_slot);

        // Nobody named: nothing to credit.
        let empty =
            SkipRewardCertificate::try_new(reward_slot, nothing, bitmap(&[], num_validators))
                .unwrap();
        assert!(ValidatedRewardCert::try_new(&bank, 7, &Some(empty), &None).unwrap().is_none());
        // A rank that is not a validator, and bytes that are not a bitmap.
        let beyond = SkipRewardCertificate::try_new(
            reward_slot,
            nothing,
            bitmap(&[num_validators + 3], num_validators + 4),
        )
        .unwrap();
        assert!(ValidatedRewardCert::try_new(&bank, 7, &Some(beyond), &None).is_err());
        let garbage = SkipRewardCertificate::try_new(reward_slot, nothing, vec![9]).unwrap();
        assert!(ValidatedRewardCert::try_new(&bank, 7, &Some(garbage), &None).is_err());
        // The reward slot must still be exactly eight slots back.
        let wrong_slot =
            SkipRewardCertificate::try_new(reward_slot + 1, nothing, bitmap(&[1], num_validators))
                .unwrap();
        assert!(ValidatedRewardCert::try_new(&bank, 7, &Some(wrong_slot), &None).is_err());
        let _ = notar;
    }
}
