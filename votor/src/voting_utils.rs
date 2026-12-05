use {
    crate::{
        commitment::CommitmentAggregationData,
        common::nonblocking_send,
        vote_history::{VoteHistory, VoteHistoryError},
        vote_history_storage::{SavedVoteHistory, SavedVoteHistoryVersions, VoteHistoryStorage},
        voting_service::BLSOp,
    },
    agave_bls_sigverify::rewards::{RewardInput, rewards_wants_vote},
    agave_votor_messages::{
        consensus_message::VoteMessage,
        metric_types::ConsensusMetricsEventSender,
        vote::Vote,
    },
    crossbeam_channel::{Sender, TrySendError},
    solana_bls_signatures::keypair::Keypair as BLSKeypair,
    solana_clock::{Epoch, Slot},
    solana_hash::Hash,
    solana_gossip::cluster_info::ClusterInfo,
    solana_keypair::Keypair,
    solana_ledger::leader_schedule_cache::LeaderScheduleCache,
    solana_pubkey::Pubkey,
    solana_runtime::{bank::Bank, bank_forks::SharableBanks, epoch_stakes::BLSPubkeyStakeEntry},
    solana_signer::Signer,
    solana_streamer::{evicting_sender::EvictingSender, streamer::ChannelSend},
    solana_transaction::Transaction,
    std::{
        collections::{BTreeMap, HashMap},
        sync::{Arc, RwLock},
    },
    thiserror::Error,
};

#[derive(Debug)]
pub enum GenerateVoteTxResult {
    // The following are transient errors
    // non voting validator, not eligible for refresh
    // until authorized keypair is overridden
    NonVoting,
    // hot spare validator, not eligible for refresh
    // until set identity is invoked
    HotSpare,
    // The hash verification at startup has not completed
    WaitForStartupVerification,
    // Wait to vote slot is not reached
    WaitToVoteSlot(Slot),
    // no rank found, this can happen if the validator
    // is not staked in the current epoch, but it may
    // still be staked in future or past epochs, so this
    // is considered a transient error
    NoRankFound,

    // The following are misconfiguration errors
    // The authorized voter for the given pubkey and Epoch does not exist
    NoAuthorizedVoter(Pubkey, Epoch),
    // The vote account associated with given pubkey does not exist
    VoteAccountNotFound(Pubkey),
    // PoC: no usable Ax one-time key for this vote
    AxKeyUnavailable(agave_votor_messages::ax::SignError),

    // The following are the successful cases
    // Generated a vote transaction
    Tx(Transaction),
    // Generated a VoteMessage
    Vote(VoteMessage),
}

impl GenerateVoteTxResult {
    pub fn is_non_voting(&self) -> bool {
        matches!(self, Self::NonVoting)
    }

    pub fn is_hot_spare(&self) -> bool {
        matches!(self, Self::HotSpare)
    }

    pub fn is_invalid_config(&self) -> bool {
        match self {
            Self::NoAuthorizedVoter(_, _)
            | Self::VoteAccountNotFound(_)
            | Self::AxKeyUnavailable(_) => true,
            Self::NonVoting
            | Self::HotSpare
            | Self::WaitForStartupVerification
            | Self::WaitToVoteSlot(_)
            | Self::NoRankFound => false,
            Self::Tx(_) | Self::Vote(_) => false,
        }
    }

    pub fn is_transient_error(&self) -> bool {
        match self {
            Self::NoAuthorizedVoter(_, _)
            | Self::VoteAccountNotFound(_)
            | Self::AxKeyUnavailable(_) => false,
            Self::NonVoting
            | Self::HotSpare
            | Self::WaitForStartupVerification
            | Self::WaitToVoteSlot(_)
            | Self::NoRankFound => true,
            Self::Tx(_) | Self::Vote(_) => false,
        }
    }
}

#[derive(Debug, Error)]
pub enum VoteError {
    #[error("Unable to generate bls vote message, transient error: {0:?}")]
    TransientError(Box<GenerateVoteTxResult>),
    #[error("Unable to generate bls vote message, configuration error: {0:?}")]
    InvalidConfig(Box<GenerateVoteTxResult>),
    #[error("Channel \"{0}\" disconnected")]
    ChannelDisconnected(&'static str),
    #[error("Saved vote history error {0}")]
    SavedVoteHistoryError(#[from] VoteHistoryError),
}

/// Context required to construct vote transactions
pub(crate) struct VotingContext {
    pub(crate) cluster_info: Arc<ClusterInfo>,
    pub(crate) leader_schedule: Arc<LeaderScheduleCache>,
    pub(crate) vote_history: VoteHistory,
    pub(crate) vote_account_pubkey: Pubkey,
    pub(crate) identity_keypair: Arc<Keypair>,
    pub(crate) authorized_voter_keypairs: Arc<RwLock<Vec<Arc<Keypair>>>>,
    pub(crate) vote_history_storage: Arc<dyn VoteHistoryStorage>,
    // The BLS keypair should always change with authorized_voter_keypairs.
    pub(crate) derived_bls_keypairs: HashMap<Pubkey, Arc<BLSKeypair>>,
    pub(crate) own_vote_sender: EvictingSender<VoteMessage>,
    pub(crate) own_reward_sender: Sender<RewardInput>,
    pub(crate) bls_sender: Sender<BLSOp>,
    pub(crate) commitment_sender: Sender<CommitmentAggregationData>,
    pub(crate) wait_to_vote_slot: Option<u64>,
    pub(crate) sharable_banks: SharableBanks,
    /// PoC: blocks the slot leader has committed to, by slot.
    pub(crate) block_commitments: BTreeMap<Slot, Vec<Hash>>,
    /// PoC: approvals this validator has sent, kept so they can be sent
    /// again if the chain stalls (white paper 5.7, "Standstill").
    pub(crate) own_approval_messages:
        BTreeMap<Slot, Vec<agave_votor_messages::wire::VersionedWireConsensusMessage>>,
    pub(crate) consensus_metrics_sender: ConsensusMetricsEventSender,
}

/// PoC: one Ax signer per vote account in this process. The seed is derived
/// from the authorized voter key, like the BLS key. The signer remembers
/// which one-time keys it has used, so it must outlive individual votes.
///
/// Returns `None` if the vote account has no key table in `bank`: the key
/// period length is read from there, and without a registered table nobody
/// could verify the votes anyway.
fn ax_signer_for(
    vote_account_pubkey: &Pubkey,
    authorized_voter_keypair: &Keypair,
    bank: &Bank,
) -> Option<Arc<agave_votor_messages::ax::VoteSigner>> {
    use agave_votor_messages::ax;
    let key = (*vote_account_pubkey, authorized_voter_keypair.pubkey());
    let mut signers = AX_SIGNERS.lock().unwrap();
    if let Some(signer) = signers.get(&key) {
        return Some(signer.clone());
    }
    // The key period length is in the validator's key table account; a
    // validator that joined after genesis has only that header there.
    let period_slots = solana_runtime::ax_keys::key_period_slots(bank, vote_account_pubkey)?;
    let first_table = solana_runtime::ax_keys::load_key_table(bank, vote_account_pubkey);
    #[allow(unused_mut)]
    let mut seed = ax::seed_from_voter_secret(
        &authorized_voter_keypair.derive_secret(ax::AX_SEED_DERIVE_MESSAGE),
    );
    #[cfg(feature = "dev-context-only-utils")]
    if ax_test_hooks::is_corrupted(vote_account_pubkey) {
        // Tests only: this validator signs with keys nobody registered.
        seed[0] ^= 0xff;
    }
    let signer = Arc::new(ax::new_signer(seed, vote_account_pubkey, period_slots));
    // The one-time keys an earlier run of this validator used are read back
    // before anything is signed. Without the journal a validator must not
    // vote: it could not tell which keys are spent.
    if let Some(dir) = AX_JOURNAL_DIRS.lock().unwrap().get(vote_account_pubkey) {
        let path = dir.join(format!("ax-used-keys-{vote_account_pubkey}.bin"));
        match signer.open_journal(&path) {
            Ok(read) => warn!(
                "ax: vote account {vote_account_pubkey}: {read} used one-time keys read from {}, \
                 nothing is signed below slot {}",
                path.display(),
                signer.floor()
            ),
            Err(err) => {
                error!(
                    "ax: vote account {vote_account_pubkey} cannot vote: used-key journal {} is \
                     unusable: {err}",
                    path.display()
                );
                return None;
            }
        }
    }
    // Our own first-period table, for proving our keys to outside verifiers
    // (finalization proofs) without generating it a second time.
    if let Some(first_table) = first_table {
        signer.install_current_table(first_table);
    }
    signers.insert(key, signer.clone());
    Some(signer)
}

/// Folder in which a vote account's used-key journal is kept, set by the
/// validator before it starts voting (its ledger folder).
static AX_JOURNAL_DIRS: std::sync::LazyLock<
    std::sync::Mutex<HashMap<Pubkey, std::path::PathBuf>>,
> = std::sync::LazyLock::new(Default::default);

/// PoC: tells the vote signer of `vote_account` where to keep its record of
/// used one-time keys across restarts.
pub fn set_ax_journal_dir(vote_account: &Pubkey, dir: &std::path::Path) {
    AX_JOURNAL_DIRS.lock().unwrap().insert(*vote_account, dir.to_path_buf());
}

type AxSigners = HashMap<(Pubkey, Pubkey), Arc<agave_votor_messages::ax::VoteSigner>>;
static AX_SIGNERS: std::sync::LazyLock<std::sync::Mutex<AxSigners>> =
    std::sync::LazyLock::new(Default::default);

/// PoC (white paper 5.4): signs an approval with this validator's Ax keys.
/// Approvals carry no BLS signature. Returns `None` if the validator has no
/// registered keys or the one-time key for this approval is already spent.
pub(crate) fn create_approval_message(
    approval: agave_votor_messages::approval::Approval,
    context: &VotingContext,
) -> Option<agave_votor_messages::wire::VersionedWireConsensusMessage> {
    use agave_votor_messages::{ax, wire::VersionedWireConsensusMessage};
    let bank = context.sharable_banks.root();
    let signer = context
        .authorized_voter_keypairs
        .read()
        .unwrap()
        .iter()
        .find_map(|keypair| ax_signer_for(&context.vote_account_pubkey, keypair, &bank))?;
    let shred_version = context.cluster_info.my_shred_version();
    match ax::sign_approval(&signer, approval, shred_version) {
        Ok(proof) => {
            // PoC (white paper 5.7): our own approval counts towards the
            // compact finalization proofs this node can hand out.
            if let Some(rank_map) = bank.get_rank_map(approval.slot())
                && let Some((_, entry)) =
                    rank_map.get_ranked_entry_for_node(&context.cluster_info.id())
            {
                ax::note_approval_for_finality_proof(
                    &context.cluster_info.id(),
                    &context.vote_account_pubkey,
                    entry.stake.into(),
                    rank_map.total_stake().into(),
                    &approval,
                    shred_version,
                    &proof,
                    |slot, key_index| signer.key_proof(slot, key_index),
                );
            }
            Some(VersionedWireConsensusMessage::new_approval(
                approval,
                proof,
                shred_version,
            ))
        }
        Err(err) => {
            warn!("Unable to sign {approval:?}: {err:?}");
            None
        }
    }
}

/// PoC (white paper 5.2): the next key root this validator should commit on
/// chain in a block it leads at `slot`: the earliest of the following
/// `ax::KEY_ROOTS_AHEAD` key periods for which `is_committed` is false.
/// `None` if all are committed, before the validator has voted once (its
/// signer does not exist yet), or while the table is being generated.
pub fn ax_key_root_to_commit(
    vote_account_pubkey: &Pubkey,
    slot: Slot,
    is_committed: impl Fn(u64) -> bool,
) -> Option<(u64, [u8; 24])> {
    #[cfg(feature = "dev-context-only-utils")]
    if ax_test_hooks::withholds_keys(vote_account_pubkey) {
        return None;
    }
    // For trying out key roots committed by transaction (the key registry
    // program): with this set a leader commits nothing in its own blocks.
    static FOOTER_ROOTS_OFF: std::sync::LazyLock<bool> =
        std::sync::LazyLock::new(|| std::env::var_os("AX_DISABLE_FOOTER_KEY_ROOTS").is_some());
    if *FOOTER_ROOTS_OFF {
        return None;
    }
    let signer = AX_SIGNERS
        .lock()
        .unwrap()
        .iter()
        .find_map(|((vote_account, _), signer)| {
            (vote_account == vote_account_pubkey).then(|| signer.clone())
        })?;
    let (next_period, next_root) = signer.next_root(slot)?;
    if !is_committed(next_period) {
        return Some((next_period, next_root));
    }
    (next_period + 1..next_period + agave_votor_messages::ax::KEY_ROOTS_AHEAD)
        .find(|period| !is_committed(*period))
        .and_then(|period| Some((period, signer.future_root(period)?)))
}

/// PoC key rotation: once per slot, hands the voting service the next
/// pieces of this validator's Ax key table for the next key period, so the
/// other validators hold it before the period starts. Driven by voting,
/// because every validator votes in every slot.
fn send_ax_key_distribution(context: &VotingContext, slot: Slot) {
    use agave_votor_messages::{ax, wire::VersionedWireConsensusMessage};
    #[cfg(feature = "dev-context-only-utils")]
    if ax_test_hooks::withholds_keys(&context.vote_account_pubkey) {
        return;
    }
    let Some(signer) = AX_SIGNERS
        .lock()
        .unwrap()
        .iter()
        .find_map(|((vote_account, _), signer)| {
            (*vote_account == context.vote_account_pubkey).then(|| signer.clone())
        })
    else {
        return;
    };
    let shred_version = context.cluster_info.my_shred_version();
    let messages: Vec<_> = signer
        .distribution(slot, ax::KEY_CHUNKS_PER_SLOT)
        .into_iter()
        .chain(signer.current_distribution(slot, ax::CURRENT_KEY_CHUNKS_PER_SLOT))
        .map(|chunk| VersionedWireConsensusMessage::new_ax_key_chunk(chunk, shred_version))
        .collect();
    if !messages.is_empty() {
        // The voting service drains this channel; losing a round only delays
        // the hand-over, since every chunk is sent again on the next cycle.
        let _ = context.bls_sender.try_send(BLSOp::PushAxKeyMessages { messages });
    }
}

/// The Ax proof this validator attaches to `vote`; lets tests predict a
/// validator's exact vote message.
#[cfg(test)]
pub(crate) fn expected_ax_proof(
    vote_account_pubkey: &Pubkey,
    authorized_voter_keypair: &Keypair,
    vote: Vote,
    shred_version: u16,
    bank: &Bank,
) -> Vec<u8> {
    agave_votor_messages::ax::sign_vote(
        &ax_signer_for(vote_account_pubkey, authorized_voter_keypair, bank).unwrap(),
        vote,
        shred_version,
    )
    .unwrap()
}

/// Test hooks for exercising Ax vote rejection in in-process clusters.
#[cfg(feature = "dev-context-only-utils")]
pub mod ax_test_hooks {
    use {solana_pubkey::Pubkey, std::{collections::HashSet, sync::{LazyLock, Mutex}}};
    static CORRUPTED: LazyLock<Mutex<HashSet<Pubkey>>> = LazyLock::new(Default::default);
    static WITHHOLDING: LazyLock<Mutex<HashSet<Pubkey>>> = LazyLock::new(Default::default);

    /// Makes the validator with this vote account never send its Ax keys for
    /// later key periods, as if it were offline for key distribution.
    pub fn withhold_keys(vote_account: Pubkey) {
        WITHHOLDING.lock().unwrap().insert(vote_account);
    }

    pub(super) fn withholds_keys(vote_account: &Pubkey) -> bool {
        WITHHOLDING.lock().unwrap().contains(vote_account)
    }

    /// Makes the validator with this vote account sign votes with an Ax seed
    /// that does not match its registered key table. Call before it starts.
    pub fn corrupt_signer(vote_account: Pubkey) {
        CORRUPTED.lock().unwrap().insert(vote_account);
    }

    pub(super) fn is_corrupted(vote_account: &Pubkey) -> bool {
        CORRUPTED.lock().unwrap().contains(vote_account)
    }
}

pub fn generate_vote_tx(
    vote: Vote,
    bank: &Bank,
    vote_account_pubkey: Pubkey,
    shred_version: u16,
    identity_keypair: &Keypair,
    authorized_voter_keypairs: &RwLock<Vec<Arc<Keypair>>>,
    wait_to_vote_slot: Option<u64>,
    derived_bls_keypairs: &mut HashMap<Pubkey, Arc<BLSKeypair>>,
) -> GenerateVoteTxResult {
    if authorized_voter_keypairs.read().unwrap().is_empty() {
        return GenerateVoteTxResult::NonVoting;
    }
    if bank.get_vote_account(&vote_account_pubkey).is_none() {
        return GenerateVoteTxResult::VoteAccountNotFound(vote_account_pubkey);
    }
    if let Some(slot) = wait_to_vote_slot
        && vote.slot() < slot
    {
        return GenerateVoteTxResult::WaitToVoteSlot(slot);
    }

    let rank_map = bank
        .get_rank_map(vote.slot())
        .unwrap_or_else(|| panic!("could not find rank map for slot {}", vote.slot()));

    let Some(&my_rank) = rank_map.get_rank_for_vote_pubkey(&vote_account_pubkey) else {
        return GenerateVoteTxResult::NoRankFound;
    };
    let BLSPubkeyStakeEntry {
        vote_account_pubkey: expected_vote_pubkey,
        node_pubkey: expected_node_pubkey,
        // PoC: a fixed placeholder, the same for every validator.
        bls_pubkey: _,
        stake,
    } = rank_map
        .get_pubkey_stake_entry(my_rank as usize)
        .expect("rank-map index should be valid");

    if expected_vote_pubkey != &vote_account_pubkey {
        warn!(
            "Rank-map vote pubkey mismatch: rank={my_rank}; expected={vote_account_pubkey}; \
             got={expected_vote_pubkey}",
        );
        return GenerateVoteTxResult::VoteAccountNotFound(vote_account_pubkey);
    }
    if expected_node_pubkey != &identity_keypair.pubkey() {
        warn!(
            "Rank-map node pubkey mismatch: rank={my_rank}; expected={expected_node_pubkey}; \
             got={}",
            identity_keypair.pubkey(),
        );
        return GenerateVoteTxResult::HotSpare;
    }

    // PoC: no BLS key is derived or compared. The key pair to vote with is
    // the one the vote account names as its authorized voter for the vote's
    // epoch; the one-time vote keys come from its secret.
    let _ = derived_bls_keypairs;
    let authorized_voter = bank.get_vote_account(&vote_account_pubkey).and_then(|account| {
        account
            .vote_state_view()
            .get_authorized_voter(bank.epoch_schedule().get_epoch(vote.slot()))
            .copied()
    });
    let Some(ax_signer) = authorized_voter_keypairs
        .read()
        .unwrap()
        .iter()
        .find(|keypair| Some(keypair.pubkey()) == authorized_voter)
        .map(|keypair| ax_signer_for(&vote_account_pubkey, keypair, bank))
    else {
        warn!(
            "No authorized voter keypair matches the authorized voter of vote account \
             {vote_account_pubkey}. Unable to vote"
        );
        return GenerateVoteTxResult::NonVoting;
    };

    // PoC: every vote also carries an Ax (hash-based) proof. If the one-time
    // key cannot be used (already spent on another message, or the slot is
    // past the key table), the vote is not sent at all.
    let Some(ax_signer) = ax_signer else {
        return GenerateVoteTxResult::AxKeyUnavailable(
            agave_votor_messages::ax::SignError::NotRegistered,
        );
    };
    let ax = match agave_votor_messages::ax::sign_vote(&ax_signer, vote, shred_version) {
        Ok(ax) => ax,
        Err(err) => return GenerateVoteTxResult::AxKeyUnavailable(err),
    };
    // PoC (white paper 5.7): our own vote counts towards the finalization
    // proofs this node can hand to outside verifiers.
    agave_votor_messages::ax::note_vote_for_finality_proof(
        &identity_keypair.pubkey(),
        &vote_account_pubkey,
        u64::from(*stake),
        u64::from(rank_map.total_stake()),
        &vote,
        shred_version,
        &ax,
        |slot, key_index| ax_signer.key_proof(slot, key_index),
    );
    GenerateVoteTxResult::Vote(VoteMessage {
        ax,
        vote,
        // No BLS signature is made; the identity point fills the field.
        signature: solana_bls_signatures::SignatureProjective::identity().into(),
        rank: my_rank,
        stake: *stake,
    })
}

/// Creates a vote message from `vote`, respecting `context.wait_to_vote_slot` only if `respect_wait_to_vote` is true
fn create_vote_message(
    vote: Vote,
    context: &mut VotingContext,
    respect_wait_to_vote: bool,
) -> Result<VoteMessage, VoteError> {
    let bank = context.sharable_banks.root();
    let wait_to_vote_slot = if respect_wait_to_vote {
        context.wait_to_vote_slot
    } else {
        None
    };
    match generate_vote_tx(
        vote,
        &bank,
        context.vote_account_pubkey,
        context.cluster_info.my_shred_version(),
        &context.identity_keypair,
        &context.authorized_voter_keypairs,
        wait_to_vote_slot,
        &mut context.derived_bls_keypairs,
    ) {
        GenerateVoteTxResult::Vote(vote_msg) => {
            send_ax_key_distribution(context, vote.slot());
            Ok(vote_msg)
        }
        e => {
            if e.is_transient_error() {
                Err(VoteError::TransientError(Box::new(e)))
            } else {
                Err(VoteError::InvalidConfig(Box::new(e)))
            }
        }
    }
}

fn handle_skippable_vote_error(err: VoteError, action: &str) -> Result<(), VoteError> {
    match err {
        VoteError::InvalidConfig(e) => {
            warn!("Failed to {action}: {e:?}");
            // These are not fatal errors, just skip the vote for now. But they are
            // misconfigurations that should be warned about.
            Ok(())
        }
        VoteError::TransientError(e) => {
            info!("Failed to {action}: {e:?}");
            // These are transient errors, just skip the vote for now.
            Ok(())
        }
        e => Err(e),
    }
}

/// Build a normal push-vote BLS op.
///
/// This updates vote history, sends the vote to the certificate pool and reward service for
/// ingestion, and saves vote history for persistence.
pub(crate) fn insert_vote_and_create_bls_message(
    vote: Vote,
    context: &mut VotingContext,
) -> Result<Option<BLSOp>, VoteError> {
    // Update and save the vote history
    context.vote_history.add_vote(vote);

    let Some(vote_msg) =
        create_and_send_own_vote_message(vote, context, /* respect_wait_to_vote */ true)?
    else {
        return Ok(None);
    };

    let saved_vote_history =
        SavedVoteHistory::new(&context.vote_history, &context.identity_keypair)?;
    context
        .vote_history_storage
        .store(&SavedVoteHistoryVersions::from(saved_vote_history))?;

    // Return vote for sending
    Ok(Some(BLSOp::PushVote {
        vote: Arc::new(vote_msg),
    }))
}

pub(crate) fn create_and_send_own_vote_message(
    vote: Vote,
    context: &mut VotingContext,
    respect_wait_to_vote: bool,
) -> Result<Option<VoteMessage>, VoteError> {
    let vote_msg = match create_vote_message(vote, context, respect_wait_to_vote) {
        Ok(vote_msg) => vote_msg,
        Err(e) => {
            handle_skippable_vote_error(e, "generate vote message")?;
            return Ok(None);
        }
    };

    let channel_name = "own_vote_sender";
    let my_pubkey = &context.cluster_info.id();
    match context.own_vote_sender.try_send(vote_msg.clone()) {
        Ok(()) => (),
        Err(TrySendError::Full(_)) => {
            warn!("{my_pubkey}: evicting channel \"{channel_name}\" was full, dropped old vote");
        }
        Err(TrySendError::Disconnected(_)) => {
            return Err(VoteError::ChannelDisconnected(channel_name));
        }
    }

    let root_slot = context.sharable_banks.root().slot();
    if rewards_wants_vote(
        my_pubkey,
        &context.leader_schedule,
        root_slot,
        &vote_msg.vote,
    ) {
        let msg = RewardInput::Own(vote_msg.clone());
        nonblocking_send(
            my_pubkey,
            &context.own_reward_sender,
            msg,
            "own_reward_sender",
        )
        .map_err(VoteError::ChannelDisconnected)?;
    }
    Ok(Some(vote_msg))
}

pub(crate) fn generate_refresh_vote_message(
    vote: Vote,
    vctx: &mut VotingContext,
) -> Result<Option<VoteMessage>, VoteError> {
    match create_vote_message(vote, vctx, /* respect_wait_to_vote */ true) {
        Ok(vote_msg) => Ok(Some(vote_msg)),
        Err(e) => {
            handle_skippable_vote_error(e, "generate refresh vote message")?;
            Ok(None)
        }
    }
}

#[cfg(test)]
mod tests {
    use {
        super::*,
        crate::vote_history_storage::NullVoteHistoryStorage,
        agave_votor_messages::{
            consensus_message::{BLS_KEYPAIR_DERIVE_SEED, Block},
            wire::get_vote_payload_to_sign,
        },
        crossbeam_channel::{Receiver, bounded},
        solana_gossip::contact_info::ContactInfo,
        solana_hash::Hash,
        solana_net_utils::SocketAddrSpace,
        solana_runtime::{
            bank::{Bank, SlotLeader},
            bank_forks::BankForks,
            epoch_stakes::VersionedEpochStakes,
            genesis_utils::{
                ValidatorVoteKeypairs, create_genesis_config_with_alpenglow_vote_accounts,
            },
        },
        std::sync::{Arc, RwLock},
    };

    fn generate_expected_consensus_message(
        ctx: &VotingContext,
        vote: Vote,
        my_bls_keypair: &BLSKeypair,
        root_bank: &Bank,
    ) -> VoteMessage {
        let payload = get_vote_payload_to_sign(vote, ctx.cluster_info.my_shred_version());
        // Votes carry no BLS signature; the field holds the identity point.
        let signature = if agave_votor_messages::ax::VOTES_CARRY_BLS {
            my_bls_keypair.sign(&payload)
        } else {
            solana_bls_signatures::SignatureProjective::identity()
        };
        let rank_map = root_bank.get_rank_map(vote.slot()).unwrap();
        let stake = rank_map.get_pubkey_stake_entry(0).unwrap().stake;
        VoteMessage {
            ax: expected_ax_proof(
                &ctx.vote_account_pubkey,
                &ctx.authorized_voter_keypairs.read().unwrap()[0],
                vote,
                ctx.cluster_info.my_shred_version(),
                root_bank,
            ),
            vote,
            signature: signature.into(),
            rank: 0,
            stake,
        }
    }

    fn setup_voting_context_and_bank_forks(
        own_vote_sender: EvictingSender<VoteMessage>,
        validator_keypairs: &[ValidatorVoteKeypairs],
        my_index: usize,
    ) -> (VotingContext, Receiver<RewardInput>) {
        let (voting_context, _, reward_votes_receiver) =
            setup_voting_context_and_bank_forks_with_forks(
                own_vote_sender,
                validator_keypairs,
                my_index,
            );
        (voting_context, reward_votes_receiver)
    }

    fn setup_voting_context_and_bank_forks_with_forks(
        own_vote_sender: EvictingSender<VoteMessage>,
        validator_keypairs: &[ValidatorVoteKeypairs],
        my_index: usize,
    ) -> (VotingContext, Arc<RwLock<BankForks>>, Receiver<RewardInput>) {
        // Can't have stake of 0, so start at 1 and go to 10. In descending order, so 0 has largest stake.
        let stakes: Vec<u64> = (1u64..=10).rev().map(|x| x.saturating_mul(100)).collect();
        let genesis = create_genesis_config_with_alpenglow_vote_accounts(
            1_000_000_000,
            validator_keypairs,
            stakes,
        );
        let bank0 = Bank::new_for_tests(&genesis.genesis_config);
        let bank_forks = BankForks::new_rw_arc(bank0);

        let my_keys = &validator_keypairs[my_index];
        let contact_info = ContactInfo::new_localhost(&my_keys.node_keypair.pubkey(), 0);
        let cluster_info = Arc::new(ClusterInfo::new(
            contact_info,
            Arc::new(my_keys.node_keypair.insecure_clone()),
            SocketAddrSpace::Unspecified,
        ));
        let sharable_banks = bank_forks.read().unwrap().sharable_banks();
        let leader_schedule = Arc::new(LeaderScheduleCache::new_from_bank(&sharable_banks.root()));
        let bls_sender = bounded(1024).0;
        let commitment_sender = bounded(1024).0;
        let consensus_metrics_sender = bounded(1024).0;
        let (own_reward_aggregates_sender, own_reward_aggregates_receiver) = bounded(1024);
        let voting_context = VotingContext {
            cluster_info,
            vote_history: VoteHistory::new(my_keys.node_keypair.pubkey(), 0),
            vote_account_pubkey: my_keys.vote_keypair.pubkey(),
            identity_keypair: Arc::new(my_keys.node_keypair.insecure_clone()),
            authorized_voter_keypairs: Arc::new(RwLock::new(vec![Arc::new(
                my_keys.vote_keypair.insecure_clone(),
            )])),
            vote_history_storage: Arc::new(NullVoteHistoryStorage::default()),
            derived_bls_keypairs: HashMap::new(),
            own_vote_sender,
            own_reward_sender: own_reward_aggregates_sender,
            bls_sender,
            commitment_sender,
            wait_to_vote_slot: None,
            sharable_banks,
            block_commitments: Default::default(),
            own_approval_messages: Default::default(),
            consensus_metrics_sender,
            leader_schedule,
        };
        (voting_context, bank_forks, own_reward_aggregates_receiver)
    }

    #[test]
    fn test_generate_own_vote_message() {
        let (own_vote_sender, own_vote_receiver) = EvictingSender::new_bounded(1024);
        // Create 10 node validatorvotekeypairs vec
        let validator_keypairs = (0..10)
            .map(|_| ValidatorVoteKeypairs::new(Keypair::new(), Keypair::new(), Keypair::new()))
            .collect::<Vec<_>>();
        let my_index = 0;
        let (mut voting_context, own_reward_aggregates_receiver) =
            setup_voting_context_and_bank_forks(own_vote_sender, &validator_keypairs, my_index);
        let my_bls_keypair = BLSKeypair::derive_from_signer(
            &validator_keypairs[my_index].vote_keypair,
            BLS_KEYPAIR_DERIVE_SEED,
        )
        .unwrap();

        // Generate a normal notarization vote and check it's sent out correctly.
        let block_id = Hash::new_unique();
        let vote_slot = 2;
        let block = Block {
            slot: vote_slot,
            block_id,
        };
        let vote = Vote::new_notarization_vote(block);
        let result = insert_vote_and_create_bls_message(vote, &mut voting_context)
            .ok()
            .unwrap()
            .unwrap();
        let expected_message = generate_expected_consensus_message(
            &voting_context,
            vote,
            &my_bls_keypair,
            &voting_context.sharable_banks.root(),
        );
        if let BLSOp::PushVote { vote } = result {
            let msg = Arc::unwrap_or_clone(vote);
            assert_eq!(msg, expected_message);
        } else {
            panic!("Expected BLSOp::VotePush, got {result:?}");
        }

        // Check that own vote sender receives the vote
        let own_vote_msg = own_vote_receiver.recv().unwrap();
        assert_eq!(own_vote_msg, expected_message);

        // Check that the reward service receives the vote.
        let reward_input = own_reward_aggregates_receiver.recv().unwrap();
        let RewardInput::Own(expected_reward_vote_msg) = reward_input else {
            panic!("invalid msg type received");
        };
        assert_eq!(expected_reward_vote_msg, expected_message);

        let refresh_vote = Vote::new_notarization_vote(Block {
            slot: vote_slot,
            block_id,
        });
        let refresh_result = generate_refresh_vote_message(refresh_vote, &mut voting_context)
            .ok()
            .unwrap()
            .unwrap();
        assert_eq!(refresh_result.vote.slot(), vote_slot);
        assert_eq!(refresh_result, expected_message);
        assert!(own_vote_receiver.try_recv().is_err());
        assert!(own_reward_aggregates_receiver.try_recv().is_err());
    }

    #[test]
    fn test_wait_to_vote_slot() {
        let (own_vote_sender, _own_vote_receiver) = EvictingSender::new_bounded(1024);
        // Create 10 node validatorvotekeypairs vec
        let validator_keypairs = (0..10)
            .map(|_| ValidatorVoteKeypairs::new(Keypair::new(), Keypair::new(), Keypair::new()))
            .collect::<Vec<_>>();
        let my_index = 0;
        let (mut voting_context, _reward_votes_receiver) =
            setup_voting_context_and_bank_forks(own_vote_sender, &validator_keypairs, my_index);

        // If we haven't reached wait_to_vote_slot yet, return Ok(None)
        voting_context.wait_to_vote_slot = Some(4);
        let vote = Vote::new_finalization_vote(2);
        assert!(
            insert_vote_and_create_bls_message(vote, &mut voting_context)
                .unwrap()
                .is_none()
        );

        // If we have reached wait_to_vote_slot, we should be able to vote
        voting_context.wait_to_vote_slot = Some(1);
        assert!(
            insert_vote_and_create_bls_message(vote, &mut voting_context)
                .unwrap()
                .is_some()
        );
    }

    #[test]
    fn test_non_voting_node() {
        let (own_vote_sender, _own_vote_receiver) = EvictingSender::new_bounded(1024);
        // Create 10 node validatorvotekeypairs vec
        let validator_keypairs = (0..10)
            .map(|_| ValidatorVoteKeypairs::new(Keypair::new(), Keypair::new(), Keypair::new()))
            .collect::<Vec<_>>();
        let my_index = 0;
        let (mut voting_context, _reward_votes_receiver) =
            setup_voting_context_and_bank_forks(own_vote_sender, &validator_keypairs, my_index);

        // Empty authorized voter keypairs to simulate non voting node
        voting_context.authorized_voter_keypairs = Arc::new(std::sync::RwLock::new(vec![]));
        let vote = Vote::new_skip_vote(5);
        assert!(matches!(
            generate_vote_tx(
                vote,
                &voting_context.sharable_banks.root(),
                voting_context.vote_account_pubkey,
                voting_context.cluster_info.my_shred_version(),
                &voting_context.identity_keypair,
                &voting_context.authorized_voter_keypairs,
                voting_context.wait_to_vote_slot,
                &mut voting_context.derived_bls_keypairs,
            ),
            GenerateVoteTxResult::NonVoting
        ));

        // Recover correct value to vote again
        voting_context.authorized_voter_keypairs = Arc::new(RwLock::new(vec![Arc::new(
            validator_keypairs[my_index].vote_keypair.insecure_clone(),
        )]));
        assert!(
            insert_vote_and_create_bls_message(vote, &mut voting_context)
                .unwrap()
                .is_some()
        );
    }

    #[test]
    fn test_wrong_identity_keypair() {
        let (own_vote_sender, _own_vote_receiver) = EvictingSender::new_bounded(1024);
        // Create 10 node validatorvotekeypairs vec
        let validator_keypairs = (0..10)
            .map(|_| ValidatorVoteKeypairs::new(Keypair::new(), Keypair::new(), Keypair::new()))
            .collect::<Vec<_>>();
        let my_index = 0;
        let (mut voting_context, _reward_votes_receiver) =
            setup_voting_context_and_bank_forks(own_vote_sender, &validator_keypairs, my_index);

        // Wrong identity keypair should return HotSpare based on rank_map.node_pubkey.
        let wrong_identity_keypair = Arc::new(Keypair::new());
        let vote = Vote::new_unique_notar(6);
        assert!(matches!(
            generate_vote_tx(
                vote,
                &voting_context.sharable_banks.root(),
                voting_context.vote_account_pubkey,
                voting_context.cluster_info.my_shred_version(),
                &wrong_identity_keypair,
                &voting_context.authorized_voter_keypairs,
                voting_context.wait_to_vote_slot,
                &mut voting_context.derived_bls_keypairs,
            ),
            GenerateVoteTxResult::HotSpare
        ));
    }

    #[test]
    fn test_wrong_vote_account_pubkey() {
        let (own_vote_sender, _own_vote_receiver) = EvictingSender::new_bounded(1024);
        // Create 10 node validatorvotekeypairs vec
        let validator_keypairs = (0..10)
            .map(|_| ValidatorVoteKeypairs::new(Keypair::new(), Keypair::new(), Keypair::new()))
            .collect::<Vec<_>>();
        let my_index = 0;
        let (mut voting_context, _reward_votes_receiver) =
            setup_voting_context_and_bank_forks(own_vote_sender, &validator_keypairs, my_index);

        // Wrong vote account pubkey
        voting_context.vote_account_pubkey = Pubkey::new_unique();
        let vote = Vote::new_unique_notar(7);
        assert!(
            generate_refresh_vote_message(vote, &mut voting_context)
                .unwrap()
                .is_none()
        );

        // Recover correct value to vote again
        voting_context.vote_account_pubkey = validator_keypairs[my_index].vote_keypair.pubkey();
        assert!(
            generate_refresh_vote_message(vote, &mut voting_context)
                .unwrap()
                .is_some()
        );
    }

    #[test]
    #[should_panic(expected = "could not find rank map for slot 1000000000")]
    fn test_panic_on_future_slot() {
        agave_logger::setup();
        let (own_vote_sender, _own_vote_receiver) = EvictingSender::new_bounded(1024);
        // Create 10 node validatorvotekeypairs vec
        let validator_keypairs = (0..10)
            .map(|_| ValidatorVoteKeypairs::new(Keypair::new(), Keypair::new(), Keypair::new()))
            .collect::<Vec<_>>();
        let my_index = 0;
        let (mut voting_context, _reward_votes_receiver) =
            setup_voting_context_and_bank_forks(own_vote_sender, &validator_keypairs, my_index);

        // If we try to vote for a slot in the future, we should panic
        let vote = Vote::new_unique_notar(1_000_000_000);
        let _ = insert_vote_and_create_bls_message(vote, &mut voting_context);
    }

    #[test]
    fn test_zero_staked_validator_fails_voting() {
        agave_logger::setup();
        let (own_vote_sender, _own_vote_receiver) = EvictingSender::new_bounded(10_000);
        // Create 10 node validatorvotekeypairs vec
        let validator_keypairs = (0..10)
            .map(|_| ValidatorVoteKeypairs::new(Keypair::new(), Keypair::new(), Keypair::new()))
            .collect::<Vec<_>>();
        let my_index = 0;
        let (mut voting_context, bank_forks, _reward_votes_receiver) =
            setup_voting_context_and_bank_forks_with_forks(
                own_vote_sender,
                &validator_keypairs,
                my_index,
            );

        // Set the stake of my_index to 0 in epoch 2
        // For epoch 2, make validator my_index to be zero stake, others have stake in ascending order, 1 < 2 < ... < 9
        let bank = voting_context.sharable_banks.root();
        assert_eq!(bank.epoch(), 0);
        assert!(bank.epoch_stakes(2).is_none());
        let vote_accounts_hash_map = validator_keypairs
            .iter()
            .enumerate()
            .map(|(i, keypairs)| {
                let stake = if i == my_index {
                    0
                } else {
                    i.saturating_mul(100)
                };
                let authorized_voter = keypairs.vote_keypair.pubkey();
                // Read vote_account from bank 0
                let vote_account = bank.get_vote_account(&authorized_voter).unwrap();
                (authorized_voter, (stake as u64, vote_account))
            })
            .collect();
        let mut new_bank = Bank::new_from_parent(bank, SlotLeader::default(), 1);
        assert!(new_bank.epoch_stakes(2).is_none());
        let epoch2_epoch_stakes = VersionedEpochStakes::new_for_tests(vote_accounts_hash_map, 2);
        new_bank.set_epoch_stakes_for_test(2, epoch2_epoch_stakes);
        assert!(new_bank.epoch_stakes(2).is_some());
        new_bank.freeze();
        bank_forks.write().unwrap().insert(new_bank);
        bank_forks.write().unwrap().set_root(1, None, None);
        voting_context.sharable_banks = bank_forks.read().unwrap().sharable_banks();

        // If we try to vote for a slot in epoch 1, it should succeed
        let first_slot_in_epoch_1 = voting_context
            .sharable_banks
            .root()
            .epoch_schedule()
            .get_first_slot_in_epoch(1);
        let vote = Vote::new_unique_notar(first_slot_in_epoch_1);
        assert!(
            insert_vote_and_create_bls_message(vote, &mut voting_context)
                .unwrap()
                .is_some()
        );

        // If we try to vote for a slot in epoch 2, we should get NoRankFound error
        let first_slot_in_epoch_2 = voting_context
            .sharable_banks
            .root()
            .epoch_schedule()
            .get_first_slot_in_epoch(2);
        let vote = Vote::new_unique_notar(first_slot_in_epoch_2);
        assert!(
            insert_vote_and_create_bls_message(vote, &mut voting_context)
                .unwrap()
                .is_none()
        );
    }
}
