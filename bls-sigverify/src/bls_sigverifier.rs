//! The BLS signature verifier.

use {
    crate::{
        bls_cert_sigverify::{CertPayload, verify_and_send_certificates},
        bls_vote_sigverify::verify_and_send_votes,
        errors::SigVerifyError,
        generated_cert_types::GeneratedCertTypes,
        rewards::{RewardInput, rewards_wants_vote},
        stats::SigVerifierStats,
        unverified_votes_batch::{UnverifiedBatch, UnverifiedVotePayload},
        vote_pool::{VotePool, VotePoolError},
    },
    agave_votor_messages::{
        VerifiedVotorSlotsMessage,
        certificate::CertificateType,
        consensus_message::Block,
        metric_types::ConsensusMetricsEventSender,
        migration::MigrationStatus,
        sig_verified_messages::SigVerifiedBatch,
        unverified_vote_message::{
            DecodedWireConsensusMessage, UnverifiedCertificate, UnverifiedVoteMessage,
        },
        vote::Vote,
        wire::{VersionedWireConsensusMessage, VotePayloadToSign},
    },
    agave_votor_transport::endpoint::{BanSender, Datagram},
    crossbeam_channel::{Receiver, Sender, TryRecvError, select},
    log::{error, info},
    rayon::{ThreadPool, ThreadPoolBuilder},
    solana_clock::{Epoch, Slot},
    solana_gossip::cluster_info::ClusterInfo,
    solana_ledger::leader_schedule_cache::LeaderScheduleCache,
    solana_measure::measure_us,
    solana_perf::packet::packet_config,
    solana_pubkey::Pubkey,
    solana_runtime::{
        bank::Bank, bank_forks::SharableBanks, epoch_stakes::BLSPubkeyToRankMap,
        validated_block_finalization::ValidatedBlockFinalizationCert,
    },
    solana_streamer::evicting_sender::EvictingSender,
    std::{
        cmp,
        collections::{HashMap, HashSet, hash_map::Entry},
        sync::{
            Arc, RwLock,
            atomic::{AtomicBool, Ordering},
        },
        thread::{self, Builder},
        time::Duration,
    },
};

/// If a certificate is so many slots in the future relative to the root slot, it is considered
/// invalid and discarded.
///
/// At 200ms slot times, 30K slots is 100mins.  We do not expect a node to catch up if it has
/// fallen so far behind.
pub const NUM_SLOTS_FOR_VERIFY: Slot = 30_000;

/// Votes further ahead of the highest ParentReady slot are discarded to bound vote tracking
/// memory while still allowing enough lookahead to maintain liveness.
const MAX_VOTE_SLOT_DISTANCE_FROM_PARENT_READY: Slot = 40;

/// PoC (white paper 5.4, 5.7): the window also follows the highest slot this
/// node has seen finalized. Upstream a lagging node is pulled forward by
/// certificates from its peers, which are admitted far ahead of the root.
/// This fork has no certificate messages, so the node's own record of
/// finality (built from the votes it does admit) has to move the window, or
/// a node more than one window behind never admits a vote again. As the
/// paper notes, once a finalization in slot s is seen, nothing from earlier
/// slots is needed to continue.
fn max_admitted_vote_slot(
    root_slot: Slot,
    highest_parent_ready_slot: Slot,
    highest_finalized_slot: Slot,
) -> Slot {
    root_slot
        .max(highest_parent_ready_slot)
        .max(highest_finalized_slot)
        .saturating_add(MAX_VOTE_SLOT_DISTANCE_FROM_PARENT_READY)
}

/// If we receive an invalid certificate or vote from a QUIC connection, we ban the sender.
/// We ban the sender for 10 seconds which prevents DoS but allows for recovery in case of instability.
pub(super) const BAN_TIMEOUT: Duration = Duration::from_secs(10);

pub struct SigVerifierContext {
    pub migration_status: Arc<MigrationStatus>,
    /// Sends peer ban commands to the transport endpoint.
    pub ban_sender: BanSender,
    pub sharable_banks: SharableBanks,
    pub highest_parent_ready: Arc<RwLock<(Slot, Block)>>,
    /// The highest finalization this node's consensus pool has recorded.
    pub highest_finalized: Arc<RwLock<Option<ValidatedBlockFinalizationCert>>>,
    pub cluster_info: Arc<ClusterInfo>,
    pub leader_schedule: Arc<LeaderScheduleCache>,
    pub num_threads: usize,
    pub generated_cert_types: Arc<GeneratedCertTypes>,
}

pub struct SigVerifierChannels {
    pub(crate) packet_receiver: Receiver<Datagram>,
    pub(crate) certificate_receiver: Receiver<(Slot, UnverifiedCertificate)>,
    pub(crate) channel_to_repair: EvictingSender<VerifiedVotorSlotsMessage>,
    pub(crate) channel_to_reward: Sender<RewardInput>,
    pub(crate) channel_to_pool: Sender<SigVerifiedBatch>,
    pub(crate) channel_to_metrics: ConsensusMetricsEventSender,
}

impl SigVerifierChannels {
    pub fn new(
        packet_receiver: Receiver<Datagram>,
        certificate_receiver: Receiver<(Slot, UnverifiedCertificate)>,
        channel_to_repair: EvictingSender<VerifiedVotorSlotsMessage>,
        channel_to_reward: Sender<RewardInput>,
        channel_to_pool: Sender<SigVerifiedBatch>,
        channel_to_metrics: ConsensusMetricsEventSender,
    ) -> Self {
        Self {
            packet_receiver,
            certificate_receiver,
            channel_to_repair,
            channel_to_reward,
            channel_to_pool,
            channel_to_metrics,
        }
    }
}

/// Starts the BLS sigverifier service in its own dedicated thread.
pub fn spawn_service(
    exit: Arc<AtomicBool>,
    context: SigVerifierContext,
    channels: SigVerifierChannels,
) -> thread::JoinHandle<()> {
    let verifier = SigVerifier::new(context, channels);

    Builder::new()
        .name("solSigVerBLS".to_string())
        .spawn(move || verifier.run(exit))
        .unwrap()
}

struct SigVerifier {
    migration_status: Arc<MigrationStatus>,
    ban_sender: BanSender,
    channels: SigVerifierChannels,
    /// Container to look up root banks from.
    sharable_banks: SharableBanks,
    highest_parent_ready: Arc<RwLock<(Slot, Block)>>,
    highest_finalized: Arc<RwLock<Option<ValidatedBlockFinalizationCert>>>,
    stats: SigVerifierStats,
    /// Set of recently verified certs to avoid duplicate work.
    verified_certs: HashSet<CertificateType>,
    /// Tracks when the cache was last pruned.
    last_checked_root_slot: Slot,
    last_checked_root_epoch: Epoch,
    cluster_info: Arc<ClusterInfo>,
    leader_schedule: Arc<LeaderScheduleCache>,
    /// thread pool to use for all parallel tasks
    thread_pool: ThreadPool,
    generated_cert_types: Arc<GeneratedCertTypes>,
    vote_pool: VotePool,
    rank_map_cache: HashMap<Epoch, Arc<BLSPubkeyToRankMap>>,
    /// PoC: what this node knows of each validator's Ax keys, by vote
    /// account: the genesis table plus tables handed over since.
    ax_peer_keys: HashMap<Pubkey, agave_votor_messages::ax::PeerKeys>,
    /// PoC: approvals verified in the current batch, on their way to the pool.
    verified_approvals: Vec<agave_votor_messages::approval::VerifiedApproval>,
    /// PoC (white paper definition 53): per slot, the relay positions and
    /// the copies of the leader's block commitment seen so far.
    commitments: std::collections::BTreeMap<Slot, CommitmentSlot>,
    /// PoC: commitment news not yet handed to the consensus pool.
    commitment_updates: Vec<agave_votor_messages::sig_verified_messages::BlockCommitmentUpdate>,
    /// PoC: per vote account, the highest slot beyond the admission window
    /// it was seen voting in (validly signed), and its stake.
    far_ahead_votes: HashMap<Pubkey, (Slot, u64)>,
    /// PoC: the highest slot that enough stake was seen voting at or beyond.
    stake_supported_vote_slot: Slot,
}

/// PoC: what a node tracks about the block commitments of one slot.
struct CommitmentSlot {
    /// The validator (by rank) holding each relay position; `None` if the
    /// slot's validator set has no stake.
    positions: Option<[u16; agave_votor_messages::ax::relays::RELAYS]>,
    copies: agave_votor_messages::ax::relays::SlotCommitments,
    /// Blocks whose commitment this node has forwarded as a relay.
    forwarded: HashSet<solana_hash::Hash>,
    /// The leader's signature on each block it committed to, kept as
    /// evidence in case it commits to a second one.
    proofs: HashMap<solana_hash::Hash, Vec<u8>>,
}

/// PoC: copies of leaders' block commitments accepted (valid leader
/// signature) and dropped (invalid), blocks that reached the copies needed,
/// and commitments this process forwarded as a relay.
pub static COMMITMENT_COPIES_ACCEPTED: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);
pub static COMMITMENT_COPIES_REJECTED: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);
pub static COMMITMENTS_READY: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
pub static COMMITMENTS_FORWARDED: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);
pub static COMMITMENT_CONFLICTS: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

/// PoC: share of stake that must be seen voting beyond the admission window
/// before the window moves there. 60% is the notarization threshold: at
/// least 40% of stake behind those votes is honest, and honest validators
/// only vote near the tip.
const STAKE_TO_MOVE_VOTE_WINDOW_PERCENT: u64 = 60;
/// PoC: times a verifier moved its vote admission window because enough
/// stake was seen voting beyond it, across all verifiers in this process.
pub static VOTE_WINDOW_MOVED_BY_STAKE: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

/// PoC: approvals whose Ax signature verified, and ones dropped because it
/// did not, across all verifiers in this process.
pub static AX_APPROVALS_ACCEPTED: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);
pub static AX_APPROVALS_REJECTED: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

/// PoC: key tables for later key periods installed after every chunk was
/// verified against the on-chain root, across all verifiers in this process.
pub static AX_KEY_TABLES_INSTALLED: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);
/// PoC: key roots read from the chain to check a peer's key chunks against.
pub static AX_KEY_ROOTS_TRUSTED: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);
/// PoC: key chunks that failed verification against the on-chain root.
pub static AX_KEY_MESSAGES_REJECTED: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);
/// PoC: key messages that could not be used yet because an earlier one had
/// not arrived.
pub static AX_KEY_MESSAGES_OUT_OF_ORDER: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);
/// PoC: votes for slots after the first key period whose Ax proof verified.
pub static AX_VOTES_ACCEPTED_AFTER_ROTATION: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

/// PoC: other validators' key tables read back from disk after a restart.
pub static AX_KEY_TABLES_RESTORED: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

/// PoC: other validators' key tables on disk. A table for a later key period
/// arrives over hours as chunks; a node that restarts would otherwise have
/// to collect every validator's current table again before it can verify
/// their votes. Files are `<vote account>-<period>.bin` in a folder the
/// validator names at start (in its ledger folder). They are trusted no
/// more than the network: a table is used only if it hashes to the root
/// its validator committed on chain.
pub mod saved_tables {
    use {
        agave_votor_messages::ax::PeerKeys,
        log::*,
        solana_pubkey::Pubkey,
        std::{
            collections::HashMap,
            path::{Path, PathBuf},
            sync::{LazyLock, Mutex},
        },
    };

    static DIRS: LazyLock<Mutex<HashMap<Pubkey, PathBuf>>> = LazyLock::new(Default::default);

    /// Sets the folder in which the node `node` keeps received key tables.
    pub fn set_dir(node: &Pubkey, dir: &Path) {
        DIRS.lock().unwrap().insert(*node, dir.to_path_buf());
    }

    fn dir(node: &Pubkey) -> Option<PathBuf> {
        DIRS.lock().unwrap().get(node).cloned()
    }

    /// Periods of `vote_account` with a file in `dir`.
    fn saved_periods(dir: &Path, vote_account: &Pubkey) -> Vec<u64> {
        let prefix = format!("{vote_account}-");
        let Ok(entries) = std::fs::read_dir(dir) else {
            return vec![];
        };
        let mut periods: Vec<u64> = entries
            .flatten()
            .filter_map(|entry| {
                entry
                    .file_name()
                    .to_str()?
                    .strip_prefix(&prefix)?
                    .strip_suffix(".bin")?
                    .parse()
                    .ok()
            })
            .collect();
        periods.sort_unstable();
        periods
    }

    /// Writes a completed table and removes the files of periods that are
    /// over (the one before `period` is kept: votes of the period that just
    /// ended are still arriving).
    pub(super) fn save(node: &Pubkey, vote_account: &Pubkey, period: u64, table: &[u8]) {
        let Some(dir) = dir(node) else {
            return;
        };
        let path = dir.join(format!("{vote_account}-{period}.bin"));
        let temporary = path.with_extension("tmp");
        let written = std::fs::create_dir_all(&dir)
            .and_then(|()| std::fs::write(&temporary, table))
            .and_then(|()| std::fs::rename(&temporary, &path));
        if let Err(err) = written {
            warn!("ax: could not keep key table {}: {err}", path.display());
            return;
        }
        for old in saved_periods(&dir, vote_account) {
            if old.saturating_add(1) < period {
                let _ = std::fs::remove_file(dir.join(format!("{vote_account}-{old}.bin")));
            }
        }
    }

    /// Installs the saved tables of `vote_account` whose root is on chain.
    /// Returns how many were installed.
    pub(super) fn restore(
        node: &Pubkey,
        vote_account: &Pubkey,
        keys: &mut PeerKeys,
        root_on_chain: impl Fn(u64) -> Option<[u8; 24]>,
    ) -> usize {
        let Some(dir) = dir(node) else {
            return 0;
        };
        let mut restored = 0;
        for period in saved_periods(&dir, vote_account) {
            let path = dir.join(format!("{vote_account}-{period}.bin"));
            let (Some(root), Ok(bytes)) = (root_on_chain(period), std::fs::read(&path)) else {
                continue;
            };
            if keys.install_saved_table(period, &bytes, &root) {
                restored += 1;
            } else if !keys.has_period(period) {
                warn!("ax: saved key table {} does not match the root on chain", path.display());
            }
        }
        restored
    }
}

/// PoC: whether an aggregate-signature certificate received from a peer or
/// read from a block is verified and used. Never, in this fork.
const ACCEPT_BLS_CERTIFICATES: bool = false;
/// PoC: such certificates dropped, across all verifiers in this process.
pub static BLS_CERTIFICATES_IGNORED: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

/// PoC: votes whose Ax proof verified, across all verifiers in this process.
pub static AX_VOTES_ACCEPTED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
/// PoC: votes dropped because their Ax proof was missing or invalid.
pub static AX_VOTES_REJECTED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

impl SigVerifier {
    fn new(context: SigVerifierContext, channels: SigVerifierChannels) -> Self {
        let SigVerifierContext {
            migration_status,
            ban_sender,
            sharable_banks,
            highest_parent_ready,
            highest_finalized,
            cluster_info,
            leader_schedule,
            num_threads,
            generated_cert_types,
        } = context;
        let thread_pool = ThreadPoolBuilder::new()
            .num_threads(num_threads)
            .thread_name(|i| format!("solSigVerBLS{i:02}"))
            .build()
            .unwrap();
        Self {
            migration_status,
            ban_sender,
            channels,
            sharable_banks,
            highest_parent_ready,
            highest_finalized,
            stats: SigVerifierStats::default(),
            verified_certs: HashSet::new(),
            vote_pool: VotePool::default(),
            last_checked_root_slot: 0,
            last_checked_root_epoch: 0,
            cluster_info,
            leader_schedule,
            thread_pool,
            generated_cert_types,
            rank_map_cache: HashMap::new(),
            ax_peer_keys: HashMap::new(),
            verified_approvals: Vec::new(),
            far_ahead_votes: HashMap::new(),
            stake_supported_vote_slot: 0,
            commitments: Default::default(),
            commitment_updates: Vec::new(),
        }
    }

    fn run(mut self, exit: Arc<AtomicBool>) {
        let mut datagrams_buffer = Vec::new();
        let mut votes_buffer = HashMap::new();
        while !exit.load(Ordering::Relaxed) {
            const SOFT_RECEIVE_CAP: usize = 5000;
            datagrams_buffer.clear();
            votes_buffer.clear();
            let Ok(certificates) = recv_inputs(
                &self.channels.packet_receiver,
                &self.channels.certificate_receiver,
                SOFT_RECEIVE_CAP,
                &mut datagrams_buffer,
            ) else {
                error!("sigverifier input channel disconnected: Exiting.");
                break;
            };
            if self.migration_status.is_pre_feature_activation() {
                continue;
            }
            self.stats.maybe_report(self.sharable_banks.root().slot());
            if datagrams_buffer.is_empty() && certificates.is_empty() {
                continue;
            }

            let (verify_res, verify_time_us) = measure_us!(self.verify_and_send_inputs(
                &self.cluster_info.id(),
                &datagrams_buffer,
                &mut votes_buffer,
                certificates
            ));
            self.stats
                .verify_and_send_batch_us
                .add_sample(verify_time_us);
            if let Err(e) = verify_res {
                error!("verify_and_send_batch() failed with {e}. Exiting.");
                break;
            }
        }
        self.stats.do_report(self.sharable_banks.root().slot());
    }

    #[cfg(test)]
    fn verify_and_send_datagrams(
        &mut self,
        datagrams: Vec<Datagram>,
    ) -> Result<(), SigVerifyError> {
        self.verify_and_send_inputs(
            &self.cluster_info.id(),
            &datagrams,
            &mut HashMap::new(),
            vec![],
        )
    }

    fn verify_and_send_inputs(
        &mut self,
        my_pubkey: &Pubkey,
        datagrams: &[Datagram],
        votes_buffer: &mut HashMap<VotePayloadToSign, UnverifiedBatch>,
        certificates: Vec<(Slot, UnverifiedCertificate)>,
    ) -> Result<(), SigVerifyError> {
        let root_bank = self.sharable_banks.root();
        self.maybe_prune_caches(&root_bank);

        let (certs, extract_msgs_us) = measure_us!(self.extract_and_filter_msgs(
            my_pubkey,
            datagrams,
            votes_buffer,
            certificates,
            &root_bank
        ));
        // PoC: hand commitment news to the consensus pool.
        if !self.commitment_updates.is_empty() {
            let updates = std::mem::take(&mut self.commitment_updates);
            let _ = self
                .channels
                .channel_to_pool
                .try_send(SigVerifiedBatch::BlockCommitments(updates));
        }
        // PoC: hand verified approvals to the consensus pool.
        if !self.verified_approvals.is_empty() {
            let approvals = std::mem::take(&mut self.verified_approvals);
            let _ = self
                .channels
                .channel_to_pool
                .try_send(SigVerifiedBatch::Approvals(approvals));
        }
        self.stats
            .extract_filter_msgs_us
            .add_sample(extract_msgs_us);

        let (votes_result, certs_result) = self.thread_pool.join(
            || {
                verify_and_send_votes(
                    votes_buffer,
                    &root_bank,
                    my_pubkey,
                    &self.leader_schedule,
                    &self.ban_sender,
                    &self.thread_pool,
                    &self.channels,
                )
            },
            || {
                verify_and_send_certificates(
                    my_pubkey,
                    &mut self.verified_certs,
                    certs,
                    &root_bank,
                    &self.channels.channel_to_pool,
                    &self.ban_sender,
                    &self.thread_pool,
                )
            },
        );

        let vote_stats = votes_result?;
        let cert_stats = certs_result?;

        self.stats.vote_stats.merge(vote_stats);
        self.stats.cert_stats.merge(cert_stats);
        Ok(())
    }

    fn maybe_prune_caches(&mut self, root_bank: &Bank) {
        let root_slot = root_bank.slot();
        let root_epoch = root_bank.epoch();
        if self.last_checked_root_slot < root_slot {
            self.last_checked_root_slot = root_slot;
            self.verified_certs.retain(|cert| cert.slot() >= root_slot);
            self.vote_pool.prune(root_slot);
            self.commitments = self.commitments.split_off(&root_slot.saturating_add(1));
            // PoC: drop Ax key tables for key periods well behind the root.
            for keys in self.ax_peer_keys.values_mut() {
                keys.prune(root_slot / u64::from(keys.period_slots()));
            }
        }
        if self.last_checked_root_epoch < root_epoch {
            self.last_checked_root_epoch = root_epoch;
            // Keeping previous epoch as we need to look up slots older than root_slot for rewards.
            self.rank_map_cache
                .retain(|epoch, _| *epoch >= root_epoch.saturating_sub(1));
        }
    }

    fn add_certificate_to_group(
        &mut self,
        cert_groups: &mut HashMap<CertificateType, Vec<CertPayload>>,
        cert: UnverifiedCertificate,
        sender_identity_pubkey: Pubkey,
    ) {
        if self.verified_certs.contains(&cert.cert_type) {
            self.stats.num_verified_certs_received += 1;
            return;
        }
        if self.generated_cert_types.has_cert(&cert.cert_type) {
            self.stats.num_generated_certs_received += 1;
            return;
        }
        cert_groups
            .entry(cert.cert_type)
            .or_default()
            .push(CertPayload {
                cert,
                sender_identity_pubkey,
            });
    }

    fn extract_and_filter_msgs(
        &mut self,
        my_pubkey: &Pubkey,
        datagrams: &[Datagram],
        votes_buffer: &mut HashMap<VotePayloadToSign, UnverifiedBatch>,
        certificates: Vec<(Slot, UnverifiedCertificate)>,
        root_bank: &Bank,
    ) -> HashMap<CertificateType, Vec<CertPayload>> {
        let root_slot = root_bank.slot();
        let highest_parent_ready_slot = self.highest_parent_ready.read().unwrap().0;
        let highest_finalized_slot = self
            .highest_finalized
            .read()
            .unwrap()
            .as_ref()
            .map_or(0, |finalized| finalized.block().slot);
        let max_vote_slot = max_admitted_vote_slot(
            root_slot,
            highest_parent_ready_slot,
            highest_finalized_slot.max(self.stake_supported_vote_slot),
        );
        let migration_slot = self.migration_status.migration_slot();
        let mut cert_groups = HashMap::<CertificateType, Vec<CertPayload>>::new();
        let mut num_pkts = 0u64;
        let my_shred_version = self.cluster_info.my_shred_version();
        for Datagram {
            peer_pubkey: sender_identity_pubkey,
            message,
            ..
        } in datagrams
        {
            num_pkts = num_pkts.saturating_add(1);
            let Ok(msg) = VersionedWireConsensusMessage::deserialize_with_expected_shred_version(
                message.as_ref(),
                packet_config(),
                my_shred_version,
            ) else {
                self.stats.num_malformed_pkts += 1;
                continue;
            };
            let decoded_msg = DecodedWireConsensusMessage::new(msg);

            match decoded_msg {
                DecodedWireConsensusMessage::BlockCommitment(commitment) => {
                    // A relay forwarded the leader's commitment. Count the
                    // copy, and tally it as the leader's vote in case the
                    // leader's own message never reached us.
                    let leader = self
                        .leader_schedule
                        .slot_leader_at(commitment.vote.slot(), Some(root_bank))
                        .map(|leader| leader.id);
                    if self.note_block_commitment(
                        my_pubkey,
                        sender_identity_pubkey,
                        root_bank,
                        max_vote_slot,
                        &commitment,
                    ) && let Some(leader) = leader
                    {
                        self.extract_and_filter_vote(
                            my_pubkey,
                            leader,
                            migration_slot,
                            max_vote_slot,
                            root_bank,
                            votes_buffer,
                            commitment,
                        );
                    }
                }
                DecodedWireConsensusMessage::Vote(unverified_vote) => {
                    // The leader's own notarization vote is its block
                    // commitment, delivered to us directly.
                    if unverified_vote.vote.is_notarization()
                        && self
                            .leader_schedule
                            .slot_leader_at(unverified_vote.vote.slot(), Some(root_bank))
                            .is_some_and(|leader| leader.id == *sender_identity_pubkey)
                    {
                        self.note_block_commitment(
                            my_pubkey,
                            sender_identity_pubkey,
                            root_bank,
                            max_vote_slot,
                            &unverified_vote,
                        );
                    }
                    self.extract_and_filter_vote(
                        my_pubkey,
                        *sender_identity_pubkey,
                        migration_slot,
                        max_vote_slot,
                        root_bank,
                        votes_buffer,
                        unverified_vote,
                    );
                }
                DecodedWireConsensusMessage::Approval(unverified) => self.handle_approval(
                    my_pubkey,
                    sender_identity_pubkey,
                    root_bank,
                    max_vote_slot,
                    unverified,
                ),
                DecodedWireConsensusMessage::AxKeyChunk(chunk) => {
                    self.handle_ax_key_chunk(my_pubkey, sender_identity_pubkey, root_bank, chunk)
                }
                DecodedWireConsensusMessage::Certificate(cert) => {
                    // PoC (white paper 5.4): there are no transferable
                    // certificates. A node forms its own from votes and
                    // approvals it verified one by one, so an aggregate
                    // signature from a peer proves nothing here and is
                    // dropped unread. (Upstream checks it against the
                    // validators' BLS keys; this fork has none on chain.)
                    if !ACCEPT_BLS_CERTIFICATES {
                        let seen = BLS_CERTIFICATES_IGNORED
                            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        if seen < 20 {
                            error!(
                                "{my_pubkey}: dropped a certificate sent by peer \
                                 {sender_identity_pubkey}: {:?}",
                                cert.cert_type
                            );
                        }
                        continue;
                    }
                    let cert_slot = cert.cert_type.slot();
                    if cert_slot < root_slot {
                        self.stats.num_old_certs_received += 1;
                        continue;
                    }
                    if cert_slot > root_slot.saturating_add(NUM_SLOTS_FOR_VERIFY) {
                        self.stats.cert_too_far_in_future += 1;
                        continue;
                    }
                    self.add_certificate_to_group(&mut cert_groups, cert, *sender_identity_pubkey);
                }
            }
        }
        for (carrier_slot, certificate) in certificates {
            // PoC: the same for a certificate found in a block.
            if !ACCEPT_BLS_CERTIFICATES {
                let seen =
                    BLS_CERTIFICATES_IGNORED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                if seen < 20 {
                    error!(
                        "{my_pubkey}: dropped a certificate found in the block of slot \
                         {carrier_slot}: {:?}",
                        certificate.cert_type
                    );
                }
                continue;
            }
            let is_genesis = matches!(&certificate.cert_type, CertificateType::Genesis(_));
            let is_active = if is_genesis {
                // Genesis certificates from blockstore are only allowed when we are in migration
                self.migration_status.is_in_migration()
            } else {
                self.migration_status
                    .should_allow_block_markers(carrier_slot)
            };
            if carrier_slot < root_slot
                || certificate.shred_version != my_shred_version
                || !is_active
            {
                continue;
            }
            let cert_slot = certificate.cert_type.slot();
            if cert_slot < root_slot {
                self.stats.num_old_certs_received += 1;
                continue;
            }
            if cert_slot > root_slot.saturating_add(NUM_SLOTS_FOR_VERIFY) {
                self.stats.cert_too_far_in_future += 1;
                continue;
            }
            let Some(sender_identity_pubkey) = self
                .leader_schedule
                .slot_leader_at(carrier_slot, Some(root_bank))
                .map(|leader| leader.id)
            else {
                continue;
            };
            self.add_certificate_to_group(&mut cert_groups, certificate, sender_identity_pubkey);
        }
        self.stats.num_pkts += num_pkts;
        cert_groups
    }

    /// PoC (white paper definition 53): `sender` delivered the slot leader's
    /// block commitment, either as the leader itself (its notarization vote)
    /// or as a relay forwarding it. If the leader's signature on it is
    /// valid, the copy counts for the relay positions `sender` holds, and
    /// for this node's own positions, since it now holds the commitment too.
    /// Queues what the voting loop and the network need to hear about:
    /// the block reaching the copies needed, a conflict with another
    /// commitment of the same leader, and the forward this node owes as a
    /// relay. Returns whether the commitment carried a valid signature.
    fn note_block_commitment(
        &mut self,
        my_pubkey: &Pubkey,
        sender: &Pubkey,
        root_bank: &Bank,
        max_vote_slot: Slot,
        commitment: &UnverifiedVoteMessage,
    ) -> bool {
        use {
            agave_votor_messages::{
                ax::relays, consensus_message::Block,
                sig_verified_messages::BlockCommitmentUpdate, wire::VersionedWireConsensusMessage,
            },
            std::sync::atomic::Ordering,
        };
        let Vote::Notarize(notarize) = commitment.vote else {
            return false;
        };
        let block = notarize.block;
        let slot = block.slot;
        if slot <= root_bank.slot() || slot > max_vote_slot {
            return false;
        }
        let Some(leader) = self.leader_schedule.slot_leader_at(slot, Some(root_bank)) else {
            return false;
        };
        if leader.id == *my_pubkey {
            // Our own block needs no commitment from anyone.
            return false;
        }
        let Some(rank_map) = root_bank.get_rank_map(slot) else {
            return false;
        };
        // Only validators deliver commitments: the leader or a relay.
        let Some((sender_rank, _)) = rank_map.get_ranked_entry_for_node(sender) else {
            return false;
        };
        let Some(leader_vote_account) = rank_map
            .get_ranked_entry_for_node(&leader.id)
            .map(|(_, entry)| entry.vote_account_pubkey)
        else {
            return false;
        };
        let my_rank = rank_map
            .get_ranked_entry_for_node(my_pubkey)
            .map(|(rank, _)| rank);
        let slot_state = self.commitments.entry(slot).or_insert_with(|| {
            let stakes: Vec<u64> = (0..rank_map.len())
                .map(|rank| {
                    rank_map
                        .get_pubkey_stake_entry(rank)
                        .map_or(0, |entry| entry.stake.into())
                })
                .collect();
            CommitmentSlot {
                positions: relays::relay_positions(slot, &stakes),
                copies: Default::default(),
                forwarded: HashSet::new(),
                proofs: HashMap::new(),
            }
        });
        let Some(positions) = slot_state.positions else {
            return false;
        };
        let my_positions = my_rank.map_or(0, |rank| relays::positions_held(&positions, rank));
        let delivered = relays::positions_held(&positions, sender_rank) | my_positions;
        let block_id = block.block_id.to_bytes();
        if slot_state.copies.covers(&block_id, delivered) {
            // Nothing new from this sender for this block.
            return true;
        }
        if !self.verify_ax_proof(&leader_vote_account, commitment, root_bank) {
            let rejected = COMMITMENT_COPIES_REJECTED.fetch_add(1, Ordering::Relaxed);
            if rejected < 20 {
                let key_period = self
                    .ax_peer_keys
                    .get(&leader_vote_account)
                    .map(|keys| (slot / u64::from(keys.period_slots()), keys.latest_period()));
                error!(
                    "ax: {my_pubkey} dropping block commitment for slot {slot} delivered by \
                     {sender} (leader {}, proof {} bytes, slot's key period and newest table \
                     held: {key_period:?})",
                    leader.id,
                    commitment.ax.len(),
                );
            }
            return false;
        }
        COMMITMENT_COPIES_ACCEPTED.fetch_add(1, Ordering::Relaxed);
        let slot_state = self.commitments.get_mut(&slot).expect("inserted above");
        let recorded = slot_state.copies.record(block_id, delivered);
        slot_state
            .proofs
            .entry(block.block_id)
            .or_insert_with(|| commitment.ax.clone());
        // Definition 53: two valid commitments for different blocks are
        // evidence of equivocation. Keep both, with what an outside
        // verifier needs to check them.
        let evidence = recorded.conflicts_with.and_then(|other| {
            let other_proof = slot_state.proofs.get(&solana_hash::Hash::new_from_array(other))?;
            Some((other, other_proof.clone()))
        });
        if let Some((other, other_proof)) = evidence {
            self.record_equivocation(
                my_pubkey,
                &leader_vote_account,
                root_bank,
                slot,
                commitment.shred_version,
                (other, other_proof),
                (block_id, commitment.ax.clone()),
            );
        }
        let slot_state = self.commitments.get_mut(&slot).expect("inserted above");
        let forward = (my_positions != 0 && slot_state.forwarded.insert(block.block_id)).then(|| {
            COMMITMENTS_FORWARDED.fetch_add(1, Ordering::Relaxed);
            VersionedWireConsensusMessage::new_block_commitment(
                block,
                commitment.ax.clone(),
                commitment.shred_version,
            )
        });
        let conflicts_with = recorded.conflicts_with.map(|other| {
            COMMITMENT_CONFLICTS.fetch_add(1, Ordering::Relaxed);
            Block {
                slot,
                block_id: solana_hash::Hash::new_from_array(other),
            }
        });
        if recorded.became_ready {
            COMMITMENTS_READY.fetch_add(1, Ordering::Relaxed);
        }
        if recorded.became_ready || conflicts_with.is_some() || forward.is_some() {
            self.commitment_updates.push(BlockCommitmentUpdate {
                block,
                ready: recorded.became_ready,
                conflicts_with,
                forward,
            });
        }
        true
    }

    /// PoC: stores proof that `validator` signed notarization votes for two
    /// blocks of `slot`; see `agave_ax_sig::finality::EquivocationProof`.
    #[allow(clippy::too_many_arguments)]
    fn record_equivocation(
        &mut self,
        my_pubkey: &Pubkey,
        validator: &Pubkey,
        root_bank: &Bank,
        slot: Slot,
        shred_version: u16,
        first: ([u8; 32], Vec<u8>),
        second: ([u8; 32], Vec<u8>),
    ) {
        use agave_votor_messages::ax::finality;
        let Some(keys) = self.ax_peer_keys(validator, root_bank) else {
            return;
        };
        let mut signer = |(block_id, proof): ([u8; 32], Vec<u8>)| {
            let (key, path) = keys.key_proof(slot, *proof.first()?)?;
            Some((
                block_id,
                finality::SignerProof {
                    validator: validator.to_bytes(),
                    proof,
                    key,
                    path,
                },
            ))
        };
        let (Some(first), Some(second)) = (signer(first), signer(second)) else {
            return;
        };
        error!(
            "ax: validator {validator} signed two blocks for slot {slot}; equivocation proof stored"
        );
        finality::evidence_for(&my_pubkey.to_bytes())
            .lock()
            .unwrap()
            .add(finality::EquivocationProof {
                slot,
                shred_version,
                first,
                second,
            });
    }

    /// PoC (white paper 5.4, 5.7): a vote arrived for a slot beyond the
    /// admission window. It is not kept, but if its Ax signature is valid
    /// it shows where its sender is voting. Once validators with
    /// [`STAKE_TO_MOVE_VOTE_WINDOW_PERCENT`] of the stake are seen voting at
    /// or beyond some slot, the window moves there, so a node that is far
    /// behind (or was connected late) can start recording finality again.
    /// Upstream, certificates from peers do this; this fork has none.
    /// Costs one slot number per validator and one signature check per vote
    /// that is higher than the sender's last one.
    fn note_far_ahead_vote(
        &mut self,
        sender_identity_pubkey: Pubkey,
        msg: &UnverifiedVoteMessage,
        root_bank: &Bank,
    ) {
        let vote_slot = msg.vote.slot();
        if vote_slot > root_bank.slot().saturating_add(NUM_SLOTS_FOR_VERIFY) {
            return;
        }
        let Some(rank_map) = root_bank.get_rank_map(root_bank.slot()) else {
            return;
        };
        let Some((vote_account, stake)) = rank_map
            .get_ranked_entry_for_node(&sender_identity_pubkey)
            .map(|(_, entry)| (entry.vote_account_pubkey, entry.stake))
        else {
            return;
        };
        if self
            .far_ahead_votes
            .get(&vote_account)
            .is_some_and(|(seen_slot, _)| vote_slot <= *seen_slot)
        {
            return;
        }
        if !self.verify_ax_proof(&vote_account, msg, root_bank) {
            return;
        }
        self.far_ahead_votes.insert(vote_account, (vote_slot, stake.into()));
        // The highest slot that enough stake is voting at or beyond.
        let needed = u128::from(u64::from(rank_map.total_stake()))
            * u128::from(STAKE_TO_MOVE_VOTE_WINDOW_PERCENT);
        let mut seen: Vec<(Slot, u64)> = self.far_ahead_votes.values().copied().collect();
        seen.sort_unstable_by(|a, b| b.0.cmp(&a.0));
        let mut stake_so_far = 0u128;
        for (slot, stake) in seen {
            stake_so_far += u128::from(stake);
            if stake_so_far * 100 >= needed {
                if slot > self.stake_supported_vote_slot {
                    self.stake_supported_vote_slot = slot;
                    VOTE_WINDOW_MOVED_BY_STAKE.fetch_add(1, Ordering::Relaxed);
                }
                break;
            }
        }
    }

    fn extract_and_filter_vote(
        &mut self,
        my_pubkey: &Pubkey,
        sender_identity_pubkey: Pubkey,
        migration_slot: Option<Slot>,
        max_vote_slot: Slot,
        root_bank: &Bank,
        votes: &mut HashMap<VotePayloadToSign, UnverifiedBatch>,
        unverified_vote: UnverifiedVoteMessage,
    ) {
        // votes from self take a different pathway.
        if &sender_identity_pubkey == my_pubkey {
            self.stats.num_keep_vote_failed += 1;
            return;
        }
        let root_slot = root_bank.slot();
        let vote_slot = unverified_vote.vote.slot();
        let is_in_range = match unverified_vote.vote {
            // Genesis votes bypass the normal range check, instead we require that they are only accepted during the
            // migration epoch and less than the migration slot
            Vote::Genesis(_) => {
                migration_slot.is_some_and(|migration_slot| vote_slot < migration_slot)
            }
            _ => vote_slot <= max_vote_slot,
        };
        if !is_in_range {
            if !unverified_vote.vote.is_genesis_vote() {
                self.note_far_ahead_vote(sender_identity_pubkey, &unverified_vote, root_bank);
            }
            self.stats.vote_too_far_in_future += 1;
            self.stats.num_keep_vote_failed += 1;
            return;
        }

        match vote_slot.cmp(&root_slot) {
            // Genesis votes are allowed on the root slot
            cmp::Ordering::Equal if unverified_vote.vote.is_genesis_vote() => (),
            // Votes are allowed at or below the root if they are useful for rewards
            cmp::Ordering::Less | cmp::Ordering::Equal => {
                if !rewards_wants_vote(
                    my_pubkey,
                    &self.leader_schedule,
                    root_slot,
                    &unverified_vote.vote,
                ) {
                    self.stats.num_old_votes_received += 1;
                    self.stats.num_keep_vote_failed += 1;
                    return;
                }
            }
            // Votes above the root are always allowed
            cmp::Ordering::Greater => (),
        }

        let vote_payload_to_sign =
            VotePayloadToSign::new_from_vote(unverified_vote.vote, unverified_vote.shred_version);
        match votes.entry(vote_payload_to_sign) {
            Entry::Vacant(e) => {
                let vote_slot = unverified_vote.vote.slot();
                let vote_epoch = root_bank.epoch_schedule().get_epoch(vote_slot);
                let rank_map = match self.rank_map_cache.entry(vote_epoch) {
                    Entry::Occupied(entry) => entry.get().clone(),
                    Entry::Vacant(entry) => {
                        let Some(rank_map) = root_bank.get_rank_map(vote_slot) else {
                            self.stats.discard_vote_no_epoch_stakes += 1;
                            self.stats.num_keep_vote_failed += 1;
                            return;
                        };
                        entry.insert(rank_map.clone()).clone()
                    }
                };
                match self.keep_vote(&rank_map, unverified_vote, sender_identity_pubkey, root_bank) {
                    Some((payload, sender_vote_account_pubkey)) => {
                        e.insert(UnverifiedBatch::new(
                            vote_payload_to_sign,
                            payload,
                            sender_vote_account_pubkey,
                            rank_map,
                        ));
                    }
                    None => {
                        self.stats.num_keep_vote_failed += 1;
                    }
                }
            }
            Entry::Occupied(mut e) => {
                let batch = e.get_mut();
                match self.keep_vote(
                    batch.rank_map(),
                    unverified_vote,
                    sender_identity_pubkey,
                    root_bank,
                ) {
                    Some((payload, sender_vote_account_pubkey)) => {
                        batch.push(payload, sender_vote_account_pubkey);
                    }
                    None => {
                        self.stats.num_keep_vote_failed += 1;
                    }
                }
            }
        }
    }

    /// PoC: this node's record of `vote_account`'s Ax keys, starting from
    /// the table registered at genesis.
    fn ax_peer_keys(
        &mut self,
        vote_account: &Pubkey,
        root_bank: &Bank,
    ) -> Option<&mut agave_votor_messages::ax::PeerKeys> {
        match self.ax_peer_keys.entry(*vote_account) {
            Entry::Occupied(entry) => Some(entry.into_mut()),
            Entry::Vacant(entry) => {
                use agave_votor_messages::ax::PeerKeys;
                // A validator from genesis has its first table on chain. One
                // that joined later has a header only: its tables come in
                // chunks, checked against the roots it committed.
                let mut keys = if let Some(table) =
                    solana_runtime::ax_keys::load_key_table(root_bank, vote_account)
                {
                    PeerKeys::new(vote_account.to_bytes(), table)
                } else if let Some(period_slots) =
                    solana_runtime::ax_keys::key_period_slots(root_bank, vote_account)
                {
                    PeerKeys::without_table(vote_account.to_bytes(), period_slots)
                } else {
                    error!("ax: no key accounts registered for vote account {vote_account}");
                    return None;
                };
                // Tables received in an earlier run of this node, checked
                // against the roots on chain like any received table.
                let restored =
                    saved_tables::restore(&self.cluster_info.id(), vote_account, &mut keys, |period| {
                        solana_runtime::ax_keys::committed_key_root(root_bank, vote_account, period)
                    });
                if restored > 0 {
                    AX_KEY_TABLES_RESTORED
                        .fetch_add(restored as u64, std::sync::atomic::Ordering::Relaxed);
                    log::warn!(
                        "ax: {restored} key table(s) of vote account {vote_account} read back from \
                         disk"
                    );
                }
                Some(entry.insert(keys))
            }
        }
    }

    /// PoC: checks the Ax proof on a vote from `vote_account`.
    fn verify_ax_proof(
        &mut self,
        vote_account: &Pubkey,
        msg: &UnverifiedVoteMessage,
        root_bank: &Bank,
    ) -> bool {
        let Some(keys) = self.ax_peer_keys(vote_account, root_bank) else {
            return false;
        };
        let valid = agave_votor_messages::ax::verify_vote_with_peer_keys(
            keys,
            msg.vote,
            msg.shred_version,
            &msg.ax,
        );
        if valid && msg.vote.slot() >= u64::from(keys.period_slots()) {
            AX_VOTES_ACCEPTED_AFTER_ROTATION.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        valid
    }

    /// PoC (white paper 5.4): an approval arrived. It counts only if it is
    /// for a live slot and its Ax signature verifies against the sender's keys.
    fn handle_approval(
        &mut self,
        my_pubkey: &Pubkey,
        sender_identity_pubkey: &Pubkey,
        root_bank: &Bank,
        max_slot: Slot,
        unverified: agave_votor_messages::approval::UnverifiedApproval,
    ) {
        use std::sync::atomic::Ordering;
        let slot = unverified.approval.slot();
        if sender_identity_pubkey == my_pubkey || slot < root_bank.slot() || slot > max_slot {
            return;
        }
        let Some((rank, vote_account, stake)) = root_bank.get_rank_map(slot).and_then(|rank_map| {
            rank_map
                .get_ranked_entry_for_node(sender_identity_pubkey)
                .map(|(rank, entry)| (rank, entry.vote_account_pubkey, entry.stake))
        }) else {
            return;
        };
        let total_stake: u64 = root_bank
            .get_rank_map(slot)
            .map_or(0, |rank_map| rank_map.total_stake().into());
        let valid = self
            .ax_peer_keys(&vote_account, root_bank)
            .is_some_and(|keys| {
                let valid = agave_votor_messages::ax::verify_approval_with_peer_keys(
                    keys,
                    unverified.approval,
                    unverified.shred_version,
                    &unverified.ax,
                );
                if valid {
                    // PoC (white paper 5.7): notarization approvals make
                    // the compact finalization proof.
                    agave_votor_messages::ax::note_approval_for_finality_proof(
                        my_pubkey,
                        &vote_account,
                        stake.into(),
                        total_stake,
                        &unverified.approval,
                        unverified.shred_version,
                        &unverified.ax,
                        |slot, key_index| keys.key_proof(slot, key_index),
                    );
                }
                valid
            });
        if !valid {
            let rejected = AX_APPROVALS_REJECTED.fetch_add(1, Ordering::Relaxed);
            if rejected < 20 {
                error!(
                    "ax: dropping approval with invalid proof from {sender_identity_pubkey}: {:?}",
                    unverified.approval
                );
            }
            return;
        }
        AX_APPROVALS_ACCEPTED.fetch_add(1, Ordering::Relaxed);
        self.verified_approvals
            .push(agave_votor_messages::approval::VerifiedApproval {
                approval: unverified.approval,
                rank,
                stake,
            });
    }

    /// PoC key rotation (white paper 5.2): a validator sent a piece of its
    /// key table for a later key period. The piece is checked against the
    /// root that validator committed on chain.
    fn handle_ax_key_chunk(
        &mut self,
        my_pubkey: &Pubkey,
        sender_identity_pubkey: &Pubkey,
        root_bank: &Bank,
        chunk: agave_votor_messages::ax::Chunk,
    ) {
        use {agave_votor_messages::ax::RotationError, std::sync::atomic::Ordering};
        if sender_identity_pubkey == my_pubkey {
            return;
        }
        // The transport authenticated the sender's identity; find its vote account.
        let Some(vote_account) = root_bank
            .get_rank_map(root_bank.slot())
            .and_then(|rank_map| {
                rank_map
                    .get_ranked_entry_for_node(sender_identity_pubkey)
                    .map(|(_, entry)| entry.vote_account_pubkey)
            })
        else {
            return;
        };
        let Some(keys) = self.ax_peer_keys(&vote_account, root_bank) else {
            return;
        };
        if !keys.has_period(chunk.period)
            && !keys.is_collecting(chunk.period)
            && let Some(root) =
                solana_runtime::ax_keys::committed_key_root(root_bank, &vote_account, chunk.period)
        {
            keys.on_trusted_root(chunk.period, root);
            AX_KEY_ROOTS_TRUSTED.fetch_add(1, Ordering::Relaxed);
        }
        match keys.on_chunk(&chunk) {
            Ok(Some(period)) => {
                AX_KEY_TABLES_INSTALLED.fetch_add(1, Ordering::Relaxed);
                info!("ax: installed key table for period {period} of vote account {vote_account}");
                if let Some(bytes) = keys.table_bytes(period) {
                    saved_tables::save(my_pubkey, &vote_account, period, &bytes);
                }
            }
            Ok(None) => (),
            // Not a failure: the sender's root for this period is not
            // finalized on chain yet. Chunks are sent again and again.
            Err(RotationError::UnknownRoot) => {
                AX_KEY_MESSAGES_OUT_OF_ORDER.fetch_add(1, Ordering::Relaxed);
            }
            Err(err) => {
                let rejected = AX_KEY_MESSAGES_REJECTED.fetch_add(1, Ordering::Relaxed);
                if rejected < 20 {
                    error!(
                        "ax: rejected key chunk from {sender_identity_pubkey} (vote account \
                         {vote_account}): {err:?}"
                    );
                }
            }
        }
    }

    /// If this vote should be verified, then returns the [`UnverifiedVotePayload`].
    fn keep_vote(
        &mut self,
        rank_map: &BLSPubkeyToRankMap,
        msg: UnverifiedVoteMessage,
        sender_identity_pubkey: Pubkey,
        root_bank: &Bank,
    ) -> Option<(UnverifiedVotePayload, Pubkey)> {
        let (rank, entry) = rank_map
            .get_ranked_entry_for_node(&sender_identity_pubkey)
            .or_else(|| {
                self.stats.discard_vote_invalid_rank += 1;
                None
            })?;
        // PoC: a vote counts only if its Ax (hash-based) proof verifies
        // against the sender's registered one-time keys. The BLS signature
        // is still checked afterwards.
        if !self.verify_ax_proof(&entry.vote_account_pubkey, &msg, root_bank) {
            let rejected = AX_VOTES_REJECTED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            if rejected < 20 {
                error!(
                    "ax: dropping vote with invalid proof from {sender_identity_pubkey} (vote \
                     account {}): {:?}, proof {} bytes",
                    entry.vote_account_pubkey,
                    msg.vote,
                    msg.ax.len(),
                );
            }
            return None;
        }
        AX_VOTES_ACCEPTED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        // PoC (white paper 5.7): keep what an outside verifier needs to see
        // that a block is final.
        if matches!(msg.vote, Vote::Notarize(_) | Vote::Finalize(_)) {
            let node = self.cluster_info.id();
            let vote_account = entry.vote_account_pubkey;
            let (stake, total_stake): (u64, u64) =
                (entry.stake.into(), rank_map.total_stake().into());
            if let Some(keys) = self.ax_peer_keys(&vote_account, root_bank) {
                agave_votor_messages::ax::note_vote_for_finality_proof(
                    &node,
                    &vote_account,
                    stake,
                    total_stake,
                    &msg.vote,
                    msg.shred_version,
                    &msg.ax,
                    |slot, key_index| keys.key_proof(slot, key_index),
                );
            }
        }
        match self.vote_pool.try_add_vote(&msg, rank, rank_map.len()) {
            Ok(()) => Some((
                UnverifiedVotePayload {
                    vote_message: msg,
                    sender_bls_pubkey: entry.bls_pubkey,
                    sender_identity_pubkey,
                    stake: entry.stake,
                    rank,
                },
                entry.vote_account_pubkey,
            )),
            Err(VotePoolError::Duplicate) => {
                self.stats.vote_pool_duplicate += 1;
                None
            }
            Err(VotePoolError::Invalid) => {
                self.stats.invalid_vote_banning_validator += 1;
                self.ban_sender.ban(sender_identity_pubkey, BAN_TIMEOUT);
                error!(
                    "bls_sigverifier: {} banned sender={sender_identity_pubkey} due to a vote that \
                     conflicts with an earlier one from it: {:?}",
                    self.cluster_info.id(),
                    msg.vote,
                );
                None
            }
        }
    }
}

/// Receives BLS datagrams and certificates recovered from blockstore. Certificate-only
/// traffic wakes the verifier immediately; datagrams retain their existing soft receive cap.
fn recv_inputs(
    packet_receiver: &Receiver<Datagram>,
    certificate_receiver: &Receiver<(Slot, UnverifiedCertificate)>,
    soft_receive_cap: usize,
    datagrams_buffer: &mut Vec<Datagram>,
) -> Result<Vec<(Slot, UnverifiedCertificate)>, ()> {
    let mut certificates = vec![];
    select! {
        recv(packet_receiver) -> datagram => {
            datagrams_buffer.push(datagram.map_err(|_| ())?);
        }
        recv(certificate_receiver) -> certificate => {
            certificates.push(certificate.map_err(|_| ())?);
        },
        default(Duration::from_secs(1)) => return Ok(certificates),
    }
    while datagrams_buffer.len() < soft_receive_cap {
        match packet_receiver.try_recv() {
            Ok(datagram) => {
                datagrams_buffer.push(datagram);
            }
            Err(TryRecvError::Empty) => break,
            Err(TryRecvError::Disconnected) => return Err(()),
        }
    }
    // Certificates from blockstore are very low throughput (1 per slot), so no need for a cap here
    certificates.extend(certificate_receiver.try_iter());
    Ok(certificates)
}

#[cfg(test)]
mod tests {
    use {
        super::*,
        agave_bls_cert_verify::cert_verify::{
            test_create_base2_certificate, test_create_base2_unverified_certificate,
            test_create_base3_certificate,
        },
        agave_votor_messages::{
            certificate::{Certificate, CertificateType},
            consensus_message::{Block, ConsensusMessage, VoteMessage},
            metric_types::ConsensusMetricsEventReceiver,
            sig_verified_messages::VoteAggregate,
            vote::Vote,
            wire::{VersionedWireConsensusMessage, get_vote_payload_to_sign},
        },
        agave_votor_transport::endpoint::{BanCommand, stub_ban_channel_for_tests},
        bitvec::prelude::{BitVec, Lsb0},
        bytes::Bytes,
        crossbeam_channel::{Receiver, TryRecvError, bounded},
        solana_bls_signatures::{
            BLS_SIGNATURE_AFFINE_SIZE, Keypair as BLSKeypair, Signature, signature::SignatureAffine,
        },
        solana_epoch_schedule::EpochSchedule,
        solana_gossip::contact_info::ContactInfo,
        solana_hash::Hash,
        solana_keypair::Keypair,
        solana_net_utils::SocketAddrSpace,
        solana_pubkey::Pubkey,
        solana_runtime::{
            bank::{Bank, SlotLeader},
            bank_forks::BankForks,
            genesis_utils::{
                ValidatorVoteKeypairs, create_genesis_config_with_alpenglow_vote_accounts,
            },
        },
        solana_signer::Signer,
        solana_signer_store::encode_base2,
        std::{
            net::{Ipv4Addr, SocketAddr},
            num::NonZero,
            sync::RwLock,
        },
        tokio::sync::mpsc,
    };

    fn new_vote_aggregate(bank: &Bank, mut msg: VoteMessage) -> VoteAggregate {
        let rank_map = bank
            .epoch_stakes_from_slot(msg.vote.slot())
            .unwrap()
            .bls_pubkey_to_rank_map();
        msg.stake = rank_map
            .get_pubkey_stake_entry(msg.rank as usize)
            .unwrap()
            .stake;
        let max_validators = rank_map.len();
        VoteAggregate::new_from_verified_vote(max_validators, msg)
    }

    struct TestContext {
        verifier: SigVerifier,
        validator_keypairs: Vec<ValidatorVoteKeypairs>,
        ban_receiver: mpsc::Receiver<BanCommand>,
        _packet_sender: Sender<Datagram>,
        repair_receiver: Receiver<VerifiedVotorSlotsMessage>,
        _reward_receiver: Receiver<RewardInput>,
        pool_receiver: Receiver<SigVerifiedBatch>,
        _metrics_receiver: ConsensusMetricsEventReceiver,
        generated_cert_types: Arc<GeneratedCertTypes>,
        _certificate_sender: Sender<(Slot, UnverifiedCertificate)>,
        bank_forks: Arc<RwLock<BankForks>>,
    }

    impl TestContext {
        fn new() -> Self {
            let (channel_to_pool, pool_receiver) = bounded(1024);
            Self::new_with_pool_channel(channel_to_pool, pool_receiver)
        }

        /// Drain pending ban requests and collect the banned pubkeys.
        fn banned_pubkeys(&mut self) -> HashSet<Pubkey> {
            let mut banned = HashSet::new();
            while let Ok(BanCommand { peer, .. }) = self.ban_receiver.try_recv() {
                banned.insert(peer);
            }
            banned
        }

        fn new_with_pool_channel(
            channel_to_pool: Sender<SigVerifiedBatch>,
            pool_receiver: Receiver<SigVerifiedBatch>,
        ) -> Self {
            let num_validators = 10;
            let validator_keypairs = (0..num_validators)
                .map(|_| ValidatorVoteKeypairs::new_rand())
                .collect::<Vec<_>>();
            let stakes_vec = (0..validator_keypairs.len())
                .map(|i| 1_000u64.saturating_sub(i as u64))
                .collect::<Vec<_>>();
            let mut genesis = create_genesis_config_with_alpenglow_vote_accounts(
                1_000_000_000,
                &validator_keypairs,
                stakes_vec,
            );
            genesis.genesis_config.epoch_schedule = EpochSchedule::without_warmup();
            let bank = Bank::new_for_tests(&genesis.genesis_config);
            let bank_forks = BankForks::new_rw_arc(bank);
            let sharable_banks = bank_forks.read().unwrap().sharable_banks();
            let keypair = Keypair::new();
            let contact_info = ContactInfo::new_localhost(&keypair.pubkey(), 0);
            let cluster_info = Arc::new(ClusterInfo::new(
                contact_info,
                Arc::new(keypair),
                SocketAddrSpace::Unspecified,
            ));
            let leader_schedule =
                Arc::new(LeaderScheduleCache::new_from_bank(&sharable_banks.root()));

            let (channel_to_repair, repair_receiver) = EvictingSender::new_bounded(1024);
            let (channel_to_reward, reward_receiver) = bounded(1024);
            let (packet_sender, packet_receiver) = bounded(1024);
            let (certificate_sender, certificate_receiver) = bounded(1024);
            let (channel_to_metrics, metrics_receiver) = bounded(1024);

            let generated_cert_types = Arc::new(GeneratedCertTypes::default());
            let (ban_sender, ban_receiver) = stub_ban_channel_for_tests(1024);
            let highest_parent_ready = Arc::new(RwLock::new((
                NUM_SLOTS_FOR_VERIFY,
                Block::new_unique(NUM_SLOTS_FOR_VERIFY.saturating_sub(1)),
            )));
            let verifier = SigVerifier::new(
                SigVerifierContext {
                    migration_status: Arc::new(MigrationStatus::default()),
                    ban_sender,
                    sharable_banks,
                    highest_parent_ready,
                    highest_finalized: Arc::new(RwLock::new(None)),
                    cluster_info,
                    leader_schedule,
                    num_threads: 4,
                    generated_cert_types: generated_cert_types.clone(),
                },
                SigVerifierChannels::new(
                    packet_receiver,
                    certificate_receiver,
                    channel_to_repair,
                    channel_to_reward,
                    channel_to_pool,
                    channel_to_metrics,
                ),
            );
            Self {
                validator_keypairs,
                verifier,
                ban_receiver,
                _packet_sender: packet_sender,
                repair_receiver,
                _reward_receiver: reward_receiver,
                pool_receiver,
                _metrics_receiver: metrics_receiver,
                generated_cert_types,
                _certificate_sender: certificate_sender,
                bank_forks,
            }
        }

        fn bls_keypairs(&self) -> Vec<BLSKeypair> {
            self.validator_keypairs
                .iter()
                .map(|k| k.bls_keypair.clone())
                .collect()
        }
    }

    fn create_signed_vote_message(
        root_bank: &Bank,
        validator_keypairs: &[ValidatorVoteKeypairs],
        shred_version: u16,
        vote: Vote,
        rank: usize,
    ) -> VoteMessage {
        let rank_map = root_bank.get_rank_map(vote.slot()).unwrap();
        let stake = rank_map.get_pubkey_stake_entry(rank).unwrap().stake;
        create_signed_vote_message_with_stake(validator_keypairs, shred_version, vote, rank, stake)
    }

    fn create_signed_vote_message_with_stake(
        validator_keypairs: &[ValidatorVoteKeypairs],
        shred_version: u16,
        vote: Vote,
        rank: usize,
        stake: NonZero<u64>,
    ) -> VoteMessage {
        let bls_keypair = &validator_keypairs[rank].bls_keypair;
        let payload = get_vote_payload_to_sign(vote, shred_version);
        let signature = SignatureAffine::from(bls_keypair.sign(&payload));
        // PoC: sign with the validator's Ax keys too, as a real validator does.
        let ax = ax_proof(validator_keypairs, rank, vote, shred_version);
        VoteMessage {
            ax,
            vote,
            signature,
            rank: rank as u16,
            stake,
        }
    }

    /// PoC: the Ax proof validator `rank` would attach to `vote`.
    fn ax_proof(
        validator_keypairs: &[ValidatorVoteKeypairs],
        rank: usize,
        vote: Vote,
        shred_version: u16,
    ) -> Vec<u8> {
        use agave_votor_messages::ax;
        let vote_keypair = &validator_keypairs[rank].vote_keypair;
        let seed = ax::seed_from_voter_secret(
            &vote_keypair.derive_secret(ax::AX_SEED_DERIVE_MESSAGE),
        );
        let signer = ax::new_signer(seed, &vote_keypair.pubkey(), ax::DEFAULT_KEY_TABLE_SLOTS);
        ax::sign_vote(&signer, vote, shred_version).unwrap_or_default()
    }

    fn expect_no_receive<T: std::fmt::Debug>(receiver: &Receiver<T>) {
        match receiver.try_recv().unwrap_err() {
            TryRecvError::Empty => (),
            e => {
                panic!("unexpected error {e:?}");
            }
        }
    }

    /// Builds a fake datagram carrying `message`, matching what transport would deliver to us.
    fn message_to_datagram(
        message: &ConsensusMessage,
        shred_version: u16,
        peer_pubkey: Pubkey,
    ) -> Datagram {
        let msg = VersionedWireConsensusMessage::new(message.clone(), shred_version);
        datagram_from_bytes(wincode::serialize(&msg).unwrap(), peer_pubkey)
    }

    fn datagram_from_bytes(message: impl Into<Bytes>, peer_pubkey: Pubkey) -> Datagram {
        Datagram {
            peer_pubkey,
            peer_address: SocketAddr::from((Ipv4Addr::LOCALHOST, 1)), // this does not bind
            message: message.into(),
        }
    }

    /// PoC (white paper definition 53): the leader's block commitment counts
    /// once enough relay positions have delivered it; copies without the
    /// leader's valid signature count for nothing; a second commitment of
    /// the same leader for another block is reported as a conflict.
    #[test]
    fn block_commitment_needs_copies_from_relays() {
        use agave_votor_messages::{
            ax::relays, sig_verified_messages::BlockCommitmentUpdate,
        };
        let mut ctx = TestContext::new();
        let root_bank = ctx.verifier.sharable_banks.root();
        let shred_version = ctx.verifier.cluster_info.my_shred_version();
        let slot = 5;
        let leader = ctx
            .verifier
            .leader_schedule
            .slot_leader_at(slot, Some(&root_bank))
            .unwrap()
            .id;
        let rank_map = root_bank.get_rank_map(slot).unwrap();
        let rank_of = |node: &Pubkey| usize::from(rank_map.get_ranked_entry_for_node(node).unwrap().0);
        let leader_rank = rank_of(&leader);
        // For each rank: where its keypairs are, and its node identity.
        let keypairs_index: Vec<usize> = (0..rank_map.len())
            .map(|rank| {
                let vote_account =
                    rank_map.get_pubkey_stake_entry(rank).unwrap().vote_account_pubkey;
                ctx.validator_keypairs
                    .iter()
                    .position(|keypairs| keypairs.vote_keypair.pubkey() == vote_account)
                    .unwrap()
            })
            .collect();
        let nodes: Vec<Pubkey> = keypairs_index
            .iter()
            .map(|index| ctx.validator_keypairs[*index].node_keypair.pubkey())
            .collect();
        let validator_keypairs: Vec<ValidatorVoteKeypairs> = ctx
            .validator_keypairs
            .iter()
            .map(|keypairs| ValidatorVoteKeypairs {
                node_keypair: keypairs.node_keypair.insecure_clone(),
                vote_keypair: keypairs.vote_keypair.insecure_clone(),
                stake_keypair: keypairs.stake_keypair.insecure_clone(),
                bls_keypair: keypairs.bls_keypair.clone(),
            })
            .collect();
        let node_of = |rank: usize| nodes[rank];
        let keypairs_rank = |rank: usize| keypairs_index[rank];
        let stakes: Vec<u64> = (0..rank_map.len())
            .map(|rank| rank_map.get_pubkey_stake_entry(rank).unwrap().stake.into())
            .collect();
        let positions = relays::relay_positions(slot, &stakes).unwrap();
        let held = |rank: usize| relays::positions_held(&positions, rank as u16).count_ones();

        let block = Block::new_unique(slot);
        let vote = Vote::new_notarization_vote(block);
        let leader_proof = ax_proof(&validator_keypairs, keypairs_rank(leader_rank), vote, shred_version);
        let forwarded_by = |rank: usize, block: Block, proof: &[u8]| {
            datagram_from_bytes(
                wincode::serialize(&VersionedWireConsensusMessage::new_block_commitment(
                    block,
                    proof.to_vec(),
                    shred_version,
                ))
                .unwrap(),
                node_of(rank),
            )
        };
        let updates = |ctx: &mut TestContext, datagram: Datagram| -> Vec<BlockCommitmentUpdate> {
            ctx.verifier.verify_and_send_datagrams(vec![datagram]).unwrap();
            ctx.pool_receiver
                .try_iter()
                .filter_map(|batch| match batch {
                    SigVerifiedBatch::BlockCommitments(updates) => Some(updates),
                    _ => None,
                })
                .flatten()
                .collect()
        };

        // A relay forwards a "commitment" the leader never signed: its own
        // vote for the block. It counts for nothing.
        let other_rank = (0..stakes.len()).find(|rank| *rank != leader_rank).unwrap();
        let own_proof = ax_proof(&validator_keypairs, keypairs_rank(other_rank), vote, shred_version);
        assert!(updates(&mut ctx, forwarded_by(other_rank, block, &own_proof)).is_empty());

        // Real copies arrive relay by relay. This node holds no relay
        // position itself (it has no stake), so it never forwards, and the
        // block is reported ready exactly when 32 positions are covered.
        let mut covered = 0;
        let mut ready_reports = 0;
        for rank in 0..stakes.len() {
            let before = covered;
            covered += held(rank);
            for update in updates(&mut ctx, forwarded_by(rank, block, &leader_proof)) {
                assert_eq!(update.block, block);
                assert_eq!(update.forward, None);
                assert_eq!(update.conflicts_with, None);
                assert!(update.ready);
                assert!(before < relays::COPIES_NEEDED && covered >= relays::COPIES_NEEDED);
                ready_reports += 1;
            }
            // The same relay again changes nothing.
            assert!(updates(&mut ctx, forwarded_by(rank, block, &leader_proof)).is_empty());
        }
        assert_eq!(covered, relays::RELAYS as u32);
        assert_eq!(ready_reports, 1);

        // The leader signs a second block for the slot; one relay with a
        // single position is enough to expose it.
        let other_block = Block::new_unique(slot);
        let conflicting_proof = ax_proof(
            &validator_keypairs,
            keypairs_rank(leader_rank),
            Vote::new_notarization_vote(other_block),
            shred_version,
        );
        let relay = (0..stakes.len()).find(|rank| held(*rank) > 0).unwrap();
        let conflict = updates(&mut ctx, forwarded_by(relay, other_block, &conflicting_proof));
        assert_eq!(conflict.len(), 1);
        assert_eq!(conflict[0].block, other_block);
        assert_eq!(conflict[0].conflicts_with, Some(block));

        // The two commitments are kept as a proof that checks out against
        // the leader's key root, as an outside verifier would check it.
        use agave_votor_messages::ax::{self, finality};
        let evidence = finality::evidence_for(&ctx.verifier.cluster_info.id().to_bytes())
            .lock()
            .unwrap()
            .proofs();
        assert_eq!(evidence.len(), 1);
        let leader_keypairs = &validator_keypairs[keypairs_rank(leader_rank)];
        let leader_vote_account = leader_keypairs.vote_keypair.pubkey();
        assert_eq!(evidence[0].validator(), leader_vote_account.to_bytes());
        assert_eq!(evidence[0].slot, slot);
        let table = solana_runtime::ax_keys::load_key_table(&root_bank, &leader_vote_account).unwrap();
        assert_eq!(
            finality::verify_equivocation(&evidence[0], table.slots(), &ax::table_root(&table)),
            Ok(())
        );
    }

    #[test]
    #[ignore = "PoC: aggregate certificates are refused, see ACCEPT_BLS_CERTIFICATES"]
    fn test_blockstore_certificate_requires_active_alpenglow() {
        let mut ctx = TestContext::new();
        let shred_version = ctx.verifier.cluster_info.my_shred_version();
        let block = Block::new_unique(1);
        let certificate = test_create_base2_unverified_certificate(
            &ctx.bls_keypairs(),
            shred_version,
            CertificateType::FinalizeFast(block),
            &[0, 1, 2, 3, 4, 5, 6, 7],
        );
        let slot = 2;

        ctx.verifier
            .verify_and_send_inputs(
                &ctx.verifier.cluster_info.id(),
                &[],
                &mut HashMap::new(),
                vec![(slot, certificate.clone())],
            )
            .unwrap();
        expect_no_receive(&ctx.pool_receiver);

        ctx.verifier.migration_status.enable_alpenglow_for_tests();
        ctx.verifier
            .verify_and_send_inputs(
                &ctx.verifier.cluster_info.id(),
                &[],
                &mut HashMap::new(),
                vec![(slot, certificate)],
            )
            .unwrap();
        let SigVerifiedBatch::Certificates(certs) = ctx.pool_receiver.try_recv().unwrap() else {
            panic!("expected a certificate batch");
        };
        assert_eq!(certs.len(), 1);
        assert_eq!(certs[0].cert_type, CertificateType::FinalizeFast(block));
    }

    #[test]
    #[ignore = "PoC: aggregate certificates are refused, see ACCEPT_BLS_CERTIFICATES"]
    fn test_old_blockstore_certificate_is_filtered() {
        let mut ctx = TestContext::new();
        let shred_version = ctx.verifier.cluster_info.my_shred_version();
        let block = Block::new_unique(1);
        let certificate = test_create_base2_unverified_certificate(
            &ctx.bls_keypairs(),
            shred_version,
            CertificateType::FinalizeFast(block),
            &[0, 1, 2, 3, 4, 5, 6, 7],
        );
        let slot = 6;
        let root_bank =
            Bank::new_from_parent(ctx.verifier.sharable_banks.root(), SlotLeader::default(), 5);
        ctx.verifier.migration_status.enable_alpenglow_for_tests();

        let mut votes_buffer = HashMap::new();
        let certs = ctx.verifier.extract_and_filter_msgs(
            &ctx.verifier.cluster_info.id(),
            &[],
            &mut votes_buffer,
            vec![(slot, certificate)],
            &root_bank,
        );
        assert!(certs.is_empty());
        assert!(votes_buffer.is_empty());
        assert_eq!(ctx.verifier.stats.num_old_certs_received.0, 1);
    }

    #[test]
    #[ignore = "PoC: aggregate certificates are refused, see ACCEPT_BLS_CERTIFICATES"]
    fn test_blssigverifier_send_packets() {
        let mut ctx = TestContext::new();

        let vote_rank1 = 2;
        let cert_ranks = [0, 2, 3, 4, 5, 7, 8, 9];
        let cert_type = CertificateType::Finalize(4);
        let vote_message1 = create_signed_vote_message(
            &ctx.verifier.sharable_banks.root(),
            &ctx.validator_keypairs,
            ctx.verifier.cluster_info.my_shred_version(),
            Vote::new_finalization_vote(5),
            vote_rank1,
        );
        let cert = test_create_base2_certificate(
            &ctx.bls_keypairs(),
            ctx.verifier.cluster_info.my_shred_version(),
            cert_type,
            &cert_ranks,
        );
        let messages1 = [
            (
                ConsensusMessage::Vote(vote_message1),
                ctx.validator_keypairs[vote_rank1].node_keypair.pubkey(),
            ),
            (ConsensusMessage::Certificate(cert), Pubkey::new_unique()),
        ];

        ctx.verifier
            .verify_and_send_datagrams(messages_to_datagrams(
                &messages1,
                ctx.verifier.cluster_info.my_shred_version(),
            ))
            .unwrap();
        assert_eq!(ctx.pool_receiver.try_iter().count(), 2);
        assert_eq!(ctx.verifier.stats.vote_stats.senders.pool_sender.sent.0, 1);
        assert_eq!(ctx.verifier.stats.cert_stats.pool_sender.sent.0, 1);
        let mut received_verified_votes1 = ctx.repair_receiver.try_recv().unwrap();
        assert_eq!(received_verified_votes1.len(), 1);
        assert_eq!(
            received_verified_votes1.remove(&5).unwrap().as_slice(),
            &[ctx.validator_keypairs[vote_rank1].vote_keypair.pubkey()]
        );

        let vote_rank2 = 3;
        let vote_message2 = create_signed_vote_message(
            &ctx.verifier.sharable_banks.root(),
            &ctx.validator_keypairs,
            ctx.verifier.cluster_info.my_shred_version(),
            Vote::new_unique_notar(6),
            vote_rank2,
        );
        let messages2 = [(
            ConsensusMessage::Vote(vote_message2),
            ctx.validator_keypairs[vote_rank2].node_keypair.pubkey(),
        )];
        ctx.verifier.stats = SigVerifierStats::default();
        ctx.verifier
            .verify_and_send_datagrams(messages_to_datagrams(
                &messages2,
                ctx.verifier.cluster_info.my_shred_version(),
            ))
            .unwrap();

        assert_eq!(ctx.pool_receiver.try_iter().count(), 1);
        assert_eq!(ctx.verifier.stats.vote_stats.senders.pool_sender.sent.0, 1);
        assert_eq!(ctx.verifier.stats.cert_stats.pool_sender.sent.0, 0);
        let mut received_verified_votes2 = ctx.repair_receiver.try_recv().unwrap();
        assert_eq!(received_verified_votes2.len(), 1);
        assert_eq!(
            received_verified_votes2.remove(&6).unwrap().as_slice(),
            &[ctx.validator_keypairs[vote_rank2].vote_keypair.pubkey()]
        );

        let vote_rank3 = 9;
        let vote_message3 = create_signed_vote_message(
            &ctx.verifier.sharable_banks.root(),
            &ctx.validator_keypairs,
            ctx.verifier.cluster_info.my_shred_version(),
            Vote::new_unique_notar_fallback(7),
            vote_rank3,
        );
        let messages3 = [(
            ConsensusMessage::Vote(vote_message3),
            ctx.validator_keypairs[vote_rank3].node_keypair.pubkey(),
        )];
        ctx.verifier.stats = SigVerifierStats::default();
        ctx.verifier
            .verify_and_send_datagrams(messages_to_datagrams(
                &messages3,
                ctx.verifier.cluster_info.my_shred_version(),
            ))
            .unwrap();
        assert_eq!(ctx.pool_receiver.try_iter().count(), 1);
        assert_eq!(ctx.verifier.stats.vote_stats.senders.pool_sender.sent.0, 1);
        assert_eq!(ctx.verifier.stats.cert_stats.pool_sender.sent.0, 0);
        let mut received_verified_votes3 = ctx.repair_receiver.try_recv().unwrap();
        assert_eq!(received_verified_votes3.len(), 1);
        assert_eq!(
            received_verified_votes3.remove(&7).unwrap().as_slice(),
            &[ctx.validator_keypairs[vote_rank3].vote_keypair.pubkey()]
        );
    }

    #[test]
    fn test_blssigverifier_verify_malformed() {
        let mut ctx = TestContext::new();

        let datagrams = vec![datagram_from_bytes(Bytes::new(), Pubkey::new_unique())];
        ctx.verifier.verify_and_send_datagrams(datagrams).unwrap();
        assert_eq!(ctx.verifier.stats.vote_stats.senders.pool_sender.sent.0, 0);
        assert_eq!(ctx.verifier.stats.cert_stats.pool_sender.sent.0, 0);
        assert_eq!(ctx.verifier.stats.num_malformed_pkts.0, 1);

        // Expect no messages since the packet was malformed
        expect_no_receive(&ctx.pool_receiver);

        // Send a packet too far in the future
        let rank = 0;
        let vote_message_no_stakes = create_signed_vote_message_with_stake(
            &ctx.validator_keypairs,
            ctx.verifier.cluster_info.my_shred_version(),
            Vote::new_finalization_vote(5_000_000_000), // very high slot
            rank,
            NonZero::new(123).unwrap(),
        );
        let messages_no_stakes = [(
            ConsensusMessage::Vote(vote_message_no_stakes),
            ctx.validator_keypairs[rank].node_keypair.pubkey(),
        )];

        ctx.verifier
            .verify_and_send_datagrams(messages_to_datagrams(
                &messages_no_stakes,
                ctx.verifier.cluster_info.my_shred_version(),
            ))
            .unwrap();

        assert_eq!(ctx.verifier.stats.vote_too_far_in_future.0, 1);
        assert_eq!(ctx.verifier.stats.num_keep_vote_failed.0, 1);
        assert_eq!(ctx.verifier.stats.discard_vote_no_epoch_stakes.0, 0);

        // Expect no messages since the packet was malformed
        expect_no_receive(&ctx.pool_receiver);

        // Send a packet with invalid rank
        let vote = Vote::new_finalization_vote(5);
        let payload = get_vote_payload_to_sign(vote, ctx.verifier.cluster_info.my_shred_version());
        let signature = SignatureAffine::from(ctx.validator_keypairs[0].bls_keypair.sign(&payload));
        let messages_invalid_rank = [(
            ConsensusMessage::Vote(VoteMessage {
                ax: Vec::new(),
                vote: Vote::new_finalization_vote(5),
                signature,
                rank: 1000, // Invalid rank
                stake: NonZero::new(123).unwrap(),
            }),
            Pubkey::new_unique(),
        )];
        ctx.verifier
            .verify_and_send_datagrams(messages_to_datagrams(
                &messages_invalid_rank,
                ctx.verifier.cluster_info.my_shred_version(),
            ))
            .unwrap();
        assert_eq!(ctx.verifier.stats.discard_vote_invalid_rank.0, 1);

        // Expect no messages since the packet was malformed
        expect_no_receive(&ctx.pool_receiver);
    }

    #[test]
    fn test_shred_version_mismatch() {
        let mut ctx = TestContext::new();
        let rank = 0;
        let msgs = [(
            ConsensusMessage::Vote(create_signed_vote_message(
                &ctx.verifier.sharable_banks.root(),
                &ctx.validator_keypairs,
                ctx.verifier.cluster_info.my_shred_version() + 1,
                Vote::new_finalization_vote(5),
                rank,
            )),
            ctx.validator_keypairs[rank].node_keypair.pubkey(),
        )];
        // creating a datagram with the wrong shred version
        let datagrams =
            messages_to_datagrams(&msgs, ctx.verifier.cluster_info.my_shred_version() + 1);
        ctx.verifier.verify_and_send_datagrams(datagrams).unwrap();
        assert_eq!(ctx.verifier.stats.vote_stats.senders.pool_sender.sent.0, 0);
        assert_eq!(ctx.verifier.stats.cert_stats.pool_sender.sent.0, 0);
        assert_eq!(ctx.verifier.stats.num_malformed_pkts.0, 1);
    }

    #[test]
    fn test_blssigverifier_send_packets_channel_full() {
        agave_logger::setup();
        let (channel_to_pool, pool_receiver) = crossbeam_channel::bounded(1);
        let mut ctx = TestContext::new_with_pool_channel(channel_to_pool, pool_receiver);

        let msg1_rank = 0;
        let msg2_rank = 2;
        let msg1 = create_signed_vote_message(
            &ctx.verifier.sharable_banks.root(),
            &ctx.validator_keypairs,
            ctx.verifier.cluster_info.my_shred_version(),
            Vote::new_finalization_vote(5),
            msg1_rank,
        );
        let msg2 = create_signed_vote_message(
            &ctx.verifier.sharable_banks.root(),
            &ctx.validator_keypairs,
            ctx.verifier.cluster_info.my_shred_version(),
            Vote::new_unique_notar_fallback(6),
            msg2_rank,
        );
        ctx.verifier
            .verify_and_send_datagrams(messages_to_datagrams(
                &[(
                    ConsensusMessage::Vote(msg1.clone()),
                    ctx.validator_keypairs[msg1_rank].node_keypair.pubkey(),
                )],
                ctx.verifier.cluster_info.my_shred_version(),
            ))
            .unwrap();

        // The cap-1 channel is now full.  The second send hits Full and falls
        // back to a blocking send (see `send_votes_to_pool`); drain in a
        // background thread so the blocking send can complete.
        let pool_receiver = ctx.pool_receiver.clone();
        let drain = std::thread::spawn(move || {
            let m1 = pool_receiver.recv().expect("recv msg1");
            let m2 = pool_receiver.recv().expect("recv msg2");
            // No leftover messages on the channel after both deliveries.
            assert!(matches!(
                pool_receiver.try_recv(),
                Err(crossbeam_channel::TryRecvError::Empty)
            ));
            (m1, m2)
        });

        ctx.verifier
            .verify_and_send_datagrams(messages_to_datagrams(
                &[(
                    ConsensusMessage::Vote(msg2.clone()),
                    ctx.validator_keypairs[msg2_rank].node_keypair.pubkey(),
                )],
                ctx.verifier.cluster_info.my_shred_version(),
            ))
            .unwrap();

        let (m1_recv, m2_recv) = drain.join().expect("drain joined");
        // Both messages were eventually delivered (no silent drop).
        let bank = ctx.verifier.sharable_banks.root();
        let batch1 = SigVerifiedBatch::Votes(vec![new_vote_aggregate(&bank, msg1)]);
        let batch2 = SigVerifiedBatch::Votes(vec![new_vote_aggregate(&bank, msg2)]);
        assert_eq!(m1_recv, batch1);
        assert_eq!(m2_recv, batch2);
        // pool_sent counts every message that made it onto the channel,
        // whether via try_send or the blocking fallback.
        assert_eq!(ctx.verifier.stats.vote_stats.senders.pool_sender.sent.0, 2);
    }

    #[test]
    fn test_blssigverifier_send_packets_receiver_closed() {
        let mut ctx = TestContext::new();

        // Close the pool receiver to simulate a disconnected channel.
        drop(ctx.pool_receiver);

        let rank = 0;
        let msg = ConsensusMessage::Vote(create_signed_vote_message(
            &ctx.verifier.sharable_banks.root(),
            &ctx.validator_keypairs,
            ctx.verifier.cluster_info.my_shred_version(),
            Vote::new_finalization_vote(5),
            rank,
        ));
        let messages = [(msg, ctx.validator_keypairs[rank].node_keypair.pubkey())];
        let result = ctx
            .verifier
            .verify_and_send_datagrams(messages_to_datagrams(
                &messages,
                ctx.verifier.cluster_info.my_shred_version(),
            ));
        assert!(result.is_err());
    }

    #[test]
    fn test_blssigverifier_verify_votes_all_valid() {
        let mut ctx = TestContext::new();

        let num_votes = 5;
        let mut packets = Vec::with_capacity(num_votes);
        let vote = Vote::new_skip_vote(42);
        let vote_payload =
            get_vote_payload_to_sign(vote, ctx.verifier.cluster_info.my_shred_version());

        for (i, validator_keypair) in ctx.validator_keypairs.iter().enumerate().take(num_votes) {
            let rank = i as u16;
            let bls_keypair = &validator_keypair.bls_keypair;
            let signature = SignatureAffine::from(bls_keypair.sign(&vote_payload));
            let consensus_message = ConsensusMessage::Vote(VoteMessage {
                ax: ax_proof(&ctx.validator_keypairs, rank as usize, vote, ctx.verifier.cluster_info.my_shred_version()),
                vote,
                signature,
                rank,
                stake: NonZero::new(123).unwrap(),
            });
            packets.push(message_to_datagram(
                &consensus_message,
                ctx.verifier.cluster_info.my_shred_version(),
                validator_keypair.node_keypair.pubkey(),
            ));
        }

        ctx.verifier.verify_and_send_datagrams(packets).unwrap();
        let batches = ctx.pool_receiver.try_iter().collect::<Vec<_>>();
        assert_eq!(batches.len(), 1);
        match &batches[0] {
            SigVerifiedBatch::Votes(aggregates) => {
                assert_eq!(aggregates.len(), 1);
                assert_eq!(aggregates[0].num_votes(), num_votes);
            }
            rest => panic!("unexpected type: {rest:?}"),
        }
    }

    #[test]
    fn test_blssigverifier_verify_votes_two_distinct_messages() {
        let mut ctx = TestContext::new();

        let num_votes_group1 = 3;
        let num_votes_group2 = 4;
        let num_votes = num_votes_group1 + num_votes_group2;
        let mut packets = Vec::with_capacity(num_votes);

        let vote1 = Vote::new_skip_vote(42);
        let vote2 = Vote::new_unique_notar(43);

        // Group 1 votes
        for (i, validator_keypair) in ctx
            .validator_keypairs
            .iter()
            .enumerate()
            .take(num_votes_group1)
        {
            let msg = ConsensusMessage::Vote(create_signed_vote_message(
                &ctx.verifier.sharable_banks.root(),
                &ctx.validator_keypairs,
                ctx.verifier.cluster_info.my_shred_version(),
                vote1,
                i,
            ));
            packets.push(message_to_datagram(
                &msg,
                ctx.verifier.cluster_info.my_shred_version(),
                validator_keypair.node_keypair.pubkey(),
            ));
        }

        // Group 2 votes
        for (i, validator_keypair) in ctx
            .validator_keypairs
            .iter()
            .enumerate()
            .skip(num_votes_group1)
            .take(num_votes_group2)
        {
            let msg = ConsensusMessage::Vote(create_signed_vote_message(
                &ctx.verifier.sharable_banks.root(),
                &ctx.validator_keypairs,
                ctx.verifier.cluster_info.my_shred_version(),
                vote2,
                i,
            ));
            packets.push(message_to_datagram(
                &msg,
                ctx.verifier.cluster_info.my_shred_version(),
                validator_keypair.node_keypair.pubkey(),
            ));
        }

        ctx.verifier.verify_and_send_datagrams(packets).unwrap();
        let batches = ctx.pool_receiver.try_iter().collect::<Vec<_>>();
        assert_eq!(batches.len(), 2);
        let (total_aggregates, total_votes_verified) = batches
            .into_iter()
            .map(|batch| match batch {
                SigVerifiedBatch::Votes(aggregates) => {
                    let total_votes = aggregates
                        .iter()
                        .map(|aggregate| aggregate.num_votes())
                        .sum::<usize>();
                    (aggregates.len(), total_votes)
                }
                rest => panic!("unexpected type: {rest:?}"),
            })
            .fold((0, 0), |(num_aggregates, num_votes), batch| {
                (num_aggregates + batch.0, num_votes + batch.1)
            });
        assert_eq!(total_aggregates, 2);
        assert_eq!(total_votes_verified, num_votes);
        assert_eq!(
            ctx.verifier.stats.vote_stats.distinct_votes_stats.count(),
            1
        );
        assert_eq!(
            ctx.verifier
                .stats
                .vote_stats
                .distinct_votes_stats
                .mean::<u64>()
                .unwrap(),
            2
        );
    }

    #[test]
    fn test_blssigverifier_verify_votes_invalid_in_two_distinct_messages() {
        let mut ctx = TestContext::new();

        let num_votes = 5;
        let invalid_rank = 3; // This voter will sign vote 2 with an invalid signature.
        let mut packets = Vec::with_capacity(num_votes);

        let vote1 = Vote::new_skip_vote(42);
        let vote1_payload =
            get_vote_payload_to_sign(vote1, ctx.verifier.cluster_info.my_shred_version());
        let vote2 = Vote::new_skip_vote(43);
        let vote2_payload =
            get_vote_payload_to_sign(vote2, ctx.verifier.cluster_info.my_shred_version());
        let invalid_payload = get_vote_payload_to_sign(
            Vote::new_skip_vote(99),
            ctx.verifier.cluster_info.my_shred_version(),
        );

        for (i, validator_keypair) in ctx.validator_keypairs.iter().enumerate().take(num_votes) {
            let rank = i as u16;
            let bls_keypair = &validator_keypair.bls_keypair;

            // Split the votes: Ranks 0, 1 sign vote 1. Ranks 2, 3, 4 sign vote 2.
            let (vote, payload) = if i < 2 {
                (vote1, &vote1_payload)
            } else {
                (vote2, &vote2_payload)
            };

            let signature = if rank == invalid_rank {
                bls_keypair.sign(&invalid_payload).into() // Invalid signature
            } else {
                bls_keypair.sign(payload).into()
            };

            let consensus_message = ConsensusMessage::Vote(VoteMessage {
                ax: ax_proof(&ctx.validator_keypairs, rank as usize, vote, ctx.verifier.cluster_info.my_shred_version()),
                vote,
                signature,
                rank,
                stake: NonZero::new(123).unwrap(),
            });
            packets.push(message_to_datagram(
                &consensus_message,
                ctx.verifier.cluster_info.my_shred_version(),
                validator_keypair.node_keypair.pubkey(),
            ));
        }

        ctx.verifier.verify_and_send_datagrams(packets).unwrap();
        let batches = ctx.pool_receiver.try_iter().collect::<Vec<_>>();
        assert_eq!(batches.len(), 2);
        let (total_aggregates, total_votes_verified) = batches
            .into_iter()
            .map(|batch| match batch {
                SigVerifiedBatch::Votes(aggregates) => {
                    for aggregate in &aggregates {
                        if aggregate.vote() == &vote2
                            && *aggregate.ranks().get(invalid_rank as usize).unwrap()
                        {
                            panic!("invalid vote verified");
                        }
                    }
                    let total_votes = aggregates.iter().map(|v| v.num_votes()).sum::<usize>();
                    (aggregates.len(), total_votes)
                }
                rest => panic!("unexpected type: {rest:?}"),
            })
            .fold((0, 0), |(num_aggregates, num_votes), batch| {
                (num_aggregates + batch.0, num_votes + batch.1)
            });
        assert_eq!(total_aggregates, 3);
        assert_eq!(total_votes_verified, num_votes - 1);
    }

    #[test]
    fn test_blssigverifier_verify_votes_one_invalid_signature() {
        let mut ctx = TestContext::new();

        let num_votes = 5;
        let invalid_rank = 2;
        let mut packets = Vec::with_capacity(num_votes);
        let mut consensus_messages = Vec::with_capacity(num_votes); // ADDED: To hold messages for later comparison.

        let vote = Vote::new_skip_vote(42);
        let valid_vote_payload =
            get_vote_payload_to_sign(vote, ctx.verifier.cluster_info.my_shred_version());
        let invalid_vote_payload = get_vote_payload_to_sign(
            Vote::new_skip_vote(99),
            ctx.verifier.cluster_info.my_shred_version(),
        );

        for (i, validator_keypair) in ctx.validator_keypairs.iter().enumerate().take(num_votes) {
            let rank = i as u16;
            let bls_keypair = &validator_keypair.bls_keypair;

            let signature = if rank == invalid_rank {
                bls_keypair.sign(&invalid_vote_payload).into() // Invalid signature
            } else {
                bls_keypair.sign(&valid_vote_payload).into() // Valid signature
            };

            let consensus_message = ConsensusMessage::Vote(VoteMessage {
                ax: ax_proof(&ctx.validator_keypairs, rank as usize, vote, ctx.verifier.cluster_info.my_shred_version()),
                vote,
                signature,
                rank,
                stake: NonZero::new(123).unwrap(),
            });

            consensus_messages.push(consensus_message.clone());

            packets.push(message_to_datagram(
                &consensus_message,
                ctx.verifier.cluster_info.my_shred_version(),
                validator_keypair.node_keypair.pubkey(),
            ));
        }

        ctx.verifier.verify_and_send_datagrams(packets).unwrap();
        let batches: Vec<_> = ctx.pool_receiver.try_iter().collect();
        assert_eq!(batches.len(), 1);
        match &batches[0] {
            SigVerifiedBatch::Votes(aggregates) => {
                assert_eq!(aggregates.len(), num_votes - 1);
            }
            rest => panic!("unexpected type: {rest:?}"),
        }

        // Ensure the message with the invalid rank is not in the sent messages.
        let mut found_msg = false;
        match &batches[0] {
            SigVerifiedBatch::Votes(aggregates) => {
                for aggregate in aggregates {
                    if *aggregate.ranks().get(invalid_rank as usize).unwrap() {
                        found_msg = true;
                        break;
                    }
                }
            }
            rest => panic!("unexpected type: {rest:?}"),
        }
        assert!(!found_msg);
    }

    /// PoC (white paper 5.4): a certificate that upstream would accept, signed
    /// by two thirds of the validators' test BLS keys, is dropped without
    /// being checked, whether it comes from a peer or out of a block, and
    /// its sender is not banned.
    #[test]
    fn certificates_are_dropped_unread() {
        let mut ctx = TestContext::new();
        let num_signers = (ctx.validator_keypairs.len() * 2).div_ceil(3);
        let cert = test_create_base2_certificate(
            &ctx.bls_keypairs(),
            ctx.verifier.cluster_info.my_shred_version(),
            CertificateType::new_unique_notar(10),
            &(0..num_signers).collect::<Vec<_>>(),
        );
        let sender = ctx.validator_keypairs[1].node_keypair.pubkey();
        let datagrams = messages_to_datagrams(
            &[(ConsensusMessage::Certificate(cert), sender)],
            ctx.verifier.cluster_info.my_shred_version(),
        );
        let before = BLS_CERTIFICATES_IGNORED.load(std::sync::atomic::Ordering::Relaxed);
        ctx.verifier.verify_and_send_datagrams(datagrams).unwrap();
        assert_eq!(ctx.pool_receiver.try_iter().count(), 0);
        assert!(BLS_CERTIFICATES_IGNORED.load(std::sync::atomic::Ordering::Relaxed) > before);
        assert_eq!(ctx.verifier.stats.cert_stats.pool_sender.sent.0, 0);
        assert!(ctx.banned_pubkeys().is_empty());
    }

    #[test]
    #[ignore = "PoC: aggregate certificates are refused, see ACCEPT_BLS_CERTIFICATES"]
    fn test_verify_certificate_base2_valid() {
        let mut ctx = TestContext::new();

        // 2/3 of validators sign the cert.
        let num_signers = (ctx.validator_keypairs.len() * 2).div_ceil(3);
        let cert_type = CertificateType::new_unique_notar(10);
        let cert = test_create_base2_certificate(
            &ctx.bls_keypairs(),
            ctx.verifier.cluster_info.my_shred_version(),
            cert_type,
            &(0..num_signers).collect::<Vec<_>>(),
        );
        let consensus_message = ConsensusMessage::Certificate(cert);
        let datagrams = messages_to_datagrams(
            &[(consensus_message, Pubkey::new_unique())],
            ctx.verifier.cluster_info.my_shred_version(),
        );

        ctx.verifier.verify_and_send_datagrams(datagrams).unwrap();
        assert_eq!(
            ctx.pool_receiver.try_iter().count(),
            1,
            "Valid Base2 certificate should be sent"
        );
    }

    #[test]
    #[ignore = "PoC: aggregate certificates are refused, see ACCEPT_BLS_CERTIFICATES"]
    fn test_verify_certificate_base2_just_enough_stake() {
        let mut ctx = TestContext::new();

        // 60% of validators sign the cert.
        let num_signers = (ctx.validator_keypairs.len() * 6).div_ceil(10);
        let cert_type = CertificateType::new_unique_notar(10);
        let cert = test_create_base2_certificate(
            &ctx.bls_keypairs(),
            ctx.verifier.cluster_info.my_shred_version(),
            cert_type,
            &(0..num_signers).collect::<Vec<_>>(),
        );
        let consensus_message = ConsensusMessage::Certificate(cert);
        let datagrams = messages_to_datagrams(
            &[(consensus_message, Pubkey::new_unique())],
            ctx.verifier.cluster_info.my_shred_version(),
        );

        ctx.verifier.verify_and_send_datagrams(datagrams).unwrap();
        assert_eq!(
            ctx.pool_receiver.try_iter().count(),
            1,
            "Valid Base2 certificate should be sent"
        );
    }

    #[test]
    #[ignore = "PoC: aggregate certificates are refused, see ACCEPT_BLS_CERTIFICATES"]
    fn test_verify_certificate_base3_valid() {
        let mut ctx = TestContext::new();

        let slot = 20;
        let cert_type = CertificateType::new_unique_notar_fallback(slot);
        let cert = test_create_base3_certificate(
            &ctx.bls_keypairs(),
            ctx.verifier.cluster_info.my_shred_version(),
            cert_type,
            &[0, 1, 2, 3],
            &[4, 5, 6],
        );
        let consensus_message = ConsensusMessage::Certificate(cert);
        let datagrams = messages_to_datagrams(
            &[(consensus_message, Pubkey::new_unique())],
            ctx.verifier.cluster_info.my_shred_version(),
        );

        ctx.verifier.verify_and_send_datagrams(datagrams).unwrap();
        assert_eq!(
            ctx.pool_receiver.try_iter().count(),
            1,
            "Valid Base3 certificate should be sent"
        );
    }

    #[test]
    #[ignore = "PoC: aggregate certificates are refused, see ACCEPT_BLS_CERTIFICATES"]
    fn test_verify_certificate_base3_just_enough_stake() {
        let mut ctx = TestContext::new();
        let slot = 20;
        let cert_type = CertificateType::new_unique_notar_fallback(slot);
        let cert = test_create_base3_certificate(
            &ctx.bls_keypairs(),
            ctx.verifier.cluster_info.my_shred_version(),
            cert_type,
            &[0, 1, 2, 3],
            &[4, 5],
        );
        let consensus_message = ConsensusMessage::Certificate(cert);
        let datagrams = messages_to_datagrams(
            &[(consensus_message, Pubkey::new_unique())],
            ctx.verifier.cluster_info.my_shred_version(),
        );

        ctx.verifier.verify_and_send_datagrams(datagrams).unwrap();
        assert_eq!(
            ctx.pool_receiver.try_iter().count(),
            1,
            "Valid Base3 certificate should be sent"
        );
    }

    #[test]
    #[ignore = "PoC: aggregate certificates are refused, see ACCEPT_BLS_CERTIFICATES"]
    fn test_verify_certificate_invalid_signature() {
        let mut ctx = TestContext::new();

        // 70% of validators sign.
        let num_signers = (ctx.validator_keypairs.len() * 7).div_ceil(10);
        let slot = 10;
        let cert_type = CertificateType::new_unique_notar(slot);
        let mut bitmap = BitVec::<u8, Lsb0>::new();
        bitmap.resize(num_signers, false);
        for i in 0..num_signers {
            bitmap.set(i, true);
        }
        let encoded_bitmap = encode_base2(&bitmap).unwrap();

        let cert = Certificate {
            cert_type,
            signature: Signature([0; BLS_SIGNATURE_AFFINE_SIZE]), // Use a default/wrong signature
            bitmap: encoded_bitmap,
        };
        let consensus_message = ConsensusMessage::Certificate(cert);
        let datagrams = messages_to_datagrams(
            &[(consensus_message, Pubkey::new_unique())],
            ctx.verifier.cluster_info.my_shred_version(),
        );

        ctx.verifier.verify_and_send_datagrams(datagrams).unwrap();
        expect_no_receive(&ctx.pool_receiver);
        assert_eq!(
            ctx.verifier
                .stats
                .cert_stats
                .certificate_verification_failed
                .0,
            1
        );
    }

    #[test]
    #[ignore = "PoC: aggregate certificates are refused, see ACCEPT_BLS_CERTIFICATES"]
    fn test_verify_mixed_valid_batch() {
        let mut ctx = TestContext::new();

        let mut packets = Vec::new();
        let num_votes = 2;

        let vote = Vote::new_skip_vote(42);
        let vote_payload =
            get_vote_payload_to_sign(vote, ctx.verifier.cluster_info.my_shred_version());
        for (i, validator_keypair) in ctx.validator_keypairs.iter().enumerate().take(num_votes) {
            let rank = i as u16;
            let bls_keypair = &validator_keypair.bls_keypair;
            let signature = bls_keypair.sign(&vote_payload).into();
            let consensus_message = ConsensusMessage::Vote(VoteMessage {
                ax: ax_proof(&ctx.validator_keypairs, rank as usize, vote, ctx.verifier.cluster_info.my_shred_version()),
                vote,
                signature,
                rank,
                stake: NonZero::new(123).unwrap(),
            });
            packets.push(message_to_datagram(
                &consensus_message,
                ctx.verifier.cluster_info.my_shred_version(),
                validator_keypair.node_keypair.pubkey(),
            ));
        }

        // 70% of validators sign.
        let num_signers = (ctx.validator_keypairs.len() * 7).div_ceil(10);
        let cert_type = CertificateType::new_unique_notar(10);
        let cert = test_create_base2_certificate(
            &ctx.bls_keypairs(),
            ctx.verifier.cluster_info.my_shred_version(),
            cert_type,
            &(0..num_signers).into_iter().collect::<Vec<_>>(),
        );
        let consensus_message_cert = ConsensusMessage::Certificate(cert);
        packets.push(message_to_datagram(
            &consensus_message_cert,
            ctx.verifier.cluster_info.my_shred_version(),
            Pubkey::new_unique(),
        ));

        ctx.verifier.verify_and_send_datagrams(packets).unwrap();
        let batches = ctx.pool_receiver.try_iter().collect::<Vec<_>>();
        assert_eq!(batches.len(), 2);

        let batch_0_was_votes = match &batches[0] {
            SigVerifiedBatch::Votes(aggregates) => {
                assert_eq!(aggregates.len(), 1);
                assert_eq!(aggregates[0].num_votes(), num_votes);
                true
            }
            SigVerifiedBatch::Certificates(certs) => {
                assert_eq!(certs.len(), 1);
                false
            }
            SigVerifiedBatch::Approvals(_) | SigVerifiedBatch::BlockCommitments(_) => {
                panic!("no approvals or block commitments were sent")
            }
        };

        match &batches[1] {
            SigVerifiedBatch::Votes(aggregates) => {
                assert!(!batch_0_was_votes);
                assert_eq!(aggregates.len(), 1);
                assert_eq!(aggregates[0].num_votes(), num_votes);
            }
            SigVerifiedBatch::Certificates(certs) => {
                assert!(batch_0_was_votes);
                assert_eq!(certs.len(), 1);
            }
            SigVerifiedBatch::Approvals(_) | SigVerifiedBatch::BlockCommitments(_) => {
                panic!("no approvals or block commitments were sent")
            }
        }
        assert_eq!(ctx.verifier.stats.vote_stats.senders.pool_sender.sent.0, 1);
        assert_eq!(ctx.verifier.stats.cert_stats.pool_sender.sent.0, 1);
    }

    #[test]
    fn test_verify_vote_with_invalid_rank() {
        let mut ctx = TestContext::new();

        let invalid_rank = 999;
        let vote = Vote::new_skip_vote(42);
        let vote_payload =
            get_vote_payload_to_sign(vote, ctx.verifier.cluster_info.my_shred_version());
        let bls_keypair = &ctx.validator_keypairs[0].bls_keypair;
        let signature = SignatureAffine::from(bls_keypair.sign(&vote_payload));

        let consensus_message = ConsensusMessage::Vote(VoteMessage {
            ax: Vec::new(),
            vote,
            signature,
            rank: invalid_rank,
            stake: NonZero::new(123).unwrap(),
        });

        let datagrams = messages_to_datagrams(
            &[(consensus_message, Pubkey::new_unique())],
            ctx.verifier.cluster_info.my_shred_version(),
        );
        ctx.verifier.verify_and_send_datagrams(datagrams).unwrap();
        expect_no_receive(&ctx.pool_receiver);
        assert_eq!(ctx.verifier.stats.discard_vote_invalid_rank.0, 1);
    }

    #[test]
    #[ignore = "PoC: aggregate certificates are refused, see ACCEPT_BLS_CERTIFICATES"]
    fn test_verify_old_vote_and_cert() {
        let mut ctx = TestContext::new();
        let bank5 =
            Bank::new_from_parent(ctx.verifier.sharable_banks.root(), SlotLeader::default(), 5);
        {
            let mut bank_forks = ctx.bank_forks.write().unwrap();
            bank_forks.insert(bank5);
            bank_forks.set_root(5, None, None);
        }

        let rank = 0;
        let vote = Vote::new_skip_vote(2);
        let vote_payload =
            get_vote_payload_to_sign(vote, ctx.verifier.cluster_info.my_shred_version());
        let bls_keypair = &ctx.validator_keypairs[rank].bls_keypair;
        let signature = SignatureAffine::from(bls_keypair.sign(&vote_payload));
        let consensus_message_vote = ConsensusMessage::Vote(VoteMessage {
            ax: ax_proof(&ctx.validator_keypairs, rank, vote, ctx.verifier.cluster_info.my_shred_version()),
            vote,
            signature,
            rank: rank.try_into().unwrap(),
            stake: NonZero::new(123).unwrap(),
        });
        let datagrams_vote = messages_to_datagrams(
            &[(
                consensus_message_vote,
                ctx.validator_keypairs[rank].node_keypair.pubkey(),
            )],
            ctx.verifier.cluster_info.my_shred_version(),
        );

        ctx.verifier
            .verify_and_send_datagrams(datagrams_vote)
            .unwrap();
        expect_no_receive(&ctx.pool_receiver);
        assert_eq!(ctx.verifier.stats.num_old_votes_received.0, 1);

        let cert = test_create_base2_certificate(
            &ctx.bls_keypairs(),
            ctx.verifier.cluster_info.my_shred_version(),
            CertificateType::Finalize(3),
            &[0], // Signer rank 0
        );
        let consensus_message_cert = ConsensusMessage::Certificate(cert);
        let datagrams_cert = messages_to_datagrams(
            &[(consensus_message_cert, Pubkey::new_unique())],
            ctx.verifier.cluster_info.my_shred_version(),
        );

        ctx.verifier
            .verify_and_send_datagrams(datagrams_cert)
            .unwrap();
        expect_no_receive(&ctx.pool_receiver);
        assert_eq!(ctx.verifier.stats.num_old_certs_received.0, 1);
        assert_eq!(ctx.verifier.stats.num_old_votes_received.0, 1);
    }

    #[test]
    #[ignore = "PoC: aggregate certificates are refused, see ACCEPT_BLS_CERTIFICATES"]
    fn test_verified_certs_are_skipped() {
        let mut ctx = TestContext::new();

        // 80% of validators sign.
        let num_signers = (ctx.validator_keypairs.len() * 8).div_ceil(10);
        let slot = 10;
        let cert_type = CertificateType::new_unique_notar(slot);
        let cert1 = test_create_base2_certificate(
            &ctx.bls_keypairs(),
            ctx.verifier.cluster_info.my_shred_version(),
            cert_type,
            &(0..num_signers).into_iter().collect::<Vec<_>>(),
        );
        let consensus_message1 = ConsensusMessage::Certificate(cert1);
        let datagrams1 = messages_to_datagrams(
            &[(consensus_message1, Pubkey::new_unique())],
            ctx.verifier.cluster_info.my_shred_version(),
        );

        ctx.verifier.verify_and_send_datagrams(datagrams1).unwrap();

        assert_eq!(ctx.pool_receiver.try_iter().count(), 1);
        assert_eq!(ctx.verifier.stats.num_verified_certs_received.0, 0);
        assert_eq!(ctx.verifier.stats.cert_stats.certs_to_sig_verify.0, 1);

        let cert2 = test_create_base2_certificate(
            &ctx.bls_keypairs(),
            ctx.verifier.cluster_info.my_shred_version(),
            cert_type,
            &(0..num_signers - 1).into_iter().collect::<Vec<_>>(),
        );
        let consensus_message2 = ConsensusMessage::Certificate(cert2);
        let datagrams2 = messages_to_datagrams(
            &[(consensus_message2, Pubkey::new_unique())],
            ctx.verifier.cluster_info.my_shred_version(),
        );

        ctx.verifier.stats = SigVerifierStats::default();
        ctx.verifier.verify_and_send_datagrams(datagrams2).unwrap();
        expect_no_receive(&ctx.pool_receiver);
        assert_eq!(ctx.verifier.stats.num_verified_certs_received.0, 1);
        assert_eq!(ctx.verifier.stats.cert_stats.certs_to_sig_verify.0, 0);
    }

    #[test]
    #[ignore = "PoC: aggregate certificates are refused, see ACCEPT_BLS_CERTIFICATES"]
    fn test_same_type_certs_verify_until_first_valid() {
        let mut ctx = TestContext::new();

        let cert_type = CertificateType::new_unique_notar(10);
        let cert1 = test_create_base2_certificate(
            &ctx.bls_keypairs(),
            ctx.verifier.cluster_info.my_shred_version(),
            cert_type,
            &(0..7).collect::<Vec<_>>(),
        );
        let cert2 = test_create_base2_certificate(
            &ctx.bls_keypairs(),
            ctx.verifier.cluster_info.my_shred_version(),
            cert_type,
            &(1..8).collect::<Vec<_>>(),
        );
        let datagrams = messages_to_datagrams(
            &[
                (ConsensusMessage::Certificate(cert1), Pubkey::new_unique()),
                (ConsensusMessage::Certificate(cert2), Pubkey::new_unique()),
            ],
            ctx.verifier.cluster_info.my_shred_version(),
        );

        ctx.verifier.verify_and_send_datagrams(datagrams).unwrap();

        let batches = ctx.pool_receiver.try_iter().collect::<Vec<_>>();
        assert_eq!(batches.len(), 1);
        match &batches[0] {
            SigVerifiedBatch::Certificates(certs) => assert_eq!(certs.len(), 1),
            rest => panic!("unexpected type: {rest:?}"),
        }
        assert_eq!(ctx.verifier.stats.cert_stats.certs_to_sig_verify.0, 1);
        assert_eq!(ctx.verifier.stats.cert_stats.sig_verified_certs.0, 1);
        assert_eq!(ctx.verifier.stats.cert_stats.redundant_certs_skipped.0, 1);
        assert_eq!(
            ctx.verifier.stats.cert_stats.unnecessary_certs_verified.0,
            0
        );
    }

    #[test]
    #[ignore = "PoC: aggregate certificates are refused, see ACCEPT_BLS_CERTIFICATES"]
    fn test_same_type_certs_try_next_candidate_after_failure() {
        let mut ctx = TestContext::new();

        let cert_type = CertificateType::new_unique_notar(10);
        let num_signers = 7;
        let mut bitmap = BitVec::<u8, Lsb0>::new();
        bitmap.resize(num_signers, false);
        for i in 0..num_signers {
            bitmap.set(i, true);
        }
        let invalid_cert = Certificate {
            cert_type,
            signature: Signature([0; BLS_SIGNATURE_AFFINE_SIZE]),
            bitmap: encode_base2(&bitmap).unwrap(),
        };
        let valid_cert = test_create_base2_certificate(
            &ctx.bls_keypairs(),
            ctx.verifier.cluster_info.my_shred_version(),
            cert_type,
            &(0..num_signers).collect::<Vec<_>>(),
        );
        let invalid_sender = Pubkey::new_unique();
        let valid_sender = Pubkey::new_unique();
        let redundant_sender = Pubkey::new_unique();
        let datagrams = messages_to_datagrams(
            &[
                (ConsensusMessage::Certificate(invalid_cert), invalid_sender),
                (
                    ConsensusMessage::Certificate(valid_cert.clone()),
                    valid_sender,
                ),
                (ConsensusMessage::Certificate(valid_cert), redundant_sender),
            ],
            ctx.verifier.cluster_info.my_shred_version(),
        );

        ctx.verifier.verify_and_send_datagrams(datagrams).unwrap();

        let batches = ctx.pool_receiver.try_iter().collect::<Vec<_>>();
        assert_eq!(batches.len(), 1);
        match &batches[0] {
            SigVerifiedBatch::Certificates(certs) => assert_eq!(certs.len(), 1),
            rest => panic!("unexpected type: {rest:?}"),
        }
        let banlist = ctx.banned_pubkeys();
        assert!(banlist.contains(&invalid_sender), "Invalid cert -> ban");
        assert!(!banlist.contains(&valid_sender), "Valid certs ok");
        assert!(!banlist.contains(&redundant_sender), "Redundant certs ok");
        assert_eq!(ctx.verifier.stats.cert_stats.certs_to_sig_verify.0, 2);
        assert_eq!(ctx.verifier.stats.cert_stats.sig_verified_certs.0, 1);
        assert_eq!(
            ctx.verifier
                .stats
                .cert_stats
                .certificate_verification_failed
                .0,
            1
        );
        assert_eq!(ctx.verifier.stats.cert_stats.redundant_certs_skipped.0, 1);
    }

    #[test]
    #[ignore = "PoC: aggregate certificates are refused, see ACCEPT_BLS_CERTIFICATES"]
    fn test_banlist_not_updated_for_valid_vote_and_cert() {
        let mut ctx = TestContext::new();

        let rank = 0;
        let vote_message = ConsensusMessage::Vote(create_signed_vote_message(
            &ctx.verifier.sharable_banks.root(),
            &ctx.validator_keypairs,
            ctx.verifier.cluster_info.my_shred_version(),
            Vote::new_skip_vote(42),
            rank,
        ));
        let cert_message = ConsensusMessage::Certificate(test_create_base2_certificate(
            &ctx.bls_keypairs(),
            ctx.verifier.cluster_info.my_shred_version(),
            CertificateType::new_unique_notar(43),
            &(0..7).collect::<Vec<_>>(),
        ));
        let vote_sender = ctx.validator_keypairs[rank].node_keypair.pubkey();
        let cert_sender = Pubkey::new_unique();
        let datagrams = messages_to_datagrams(
            &[(vote_message, vote_sender), (cert_message, cert_sender)],
            ctx.verifier.cluster_info.my_shred_version(),
        );

        ctx.verifier.verify_and_send_datagrams(datagrams).unwrap();
        assert_eq!(ctx.pool_receiver.try_iter().count(), 2);
        let banned = ctx.banned_pubkeys();
        assert!(!banned.contains(&vote_sender));
        assert!(!banned.contains(&cert_sender));
    }

    #[test]
    fn test_banlist_updates_for_invalid_votes() {
        let mut ctx = TestContext::new();

        let vote = Vote::new_skip_vote(42);
        let valid_payload =
            get_vote_payload_to_sign(vote, ctx.verifier.cluster_info.my_shred_version());
        let invalid_payload = get_vote_payload_to_sign(
            Vote::new_skip_vote(999),
            ctx.verifier.cluster_info.my_shred_version(),
        );
        let invalid_indexes = [1usize, 3usize];
        let messages: Vec<_> = ctx
            .validator_keypairs
            .iter()
            .enumerate()
            .take(5)
            .map(|(i, keypair)| {
                let signature = if invalid_indexes.contains(&i) {
                    keypair.bls_keypair.sign(&invalid_payload).into()
                } else {
                    keypair.bls_keypair.sign(&valid_payload).into()
                };
                let message = ConsensusMessage::Vote(VoteMessage {
                    ax: ax_proof(&ctx.validator_keypairs, i, vote, ctx.verifier.cluster_info.my_shred_version()),
                    vote,
                    signature,
                    rank: i as u16,
                    stake: NonZero::new(123).unwrap(),
                });
                (message, keypair.node_keypair.pubkey())
            })
            .collect();

        ctx.verifier
            .verify_and_send_datagrams(messages_to_datagrams(
                &messages,
                ctx.verifier.cluster_info.my_shred_version(),
            ))
            .unwrap();
        let batches = ctx.pool_receiver.try_iter().collect::<Vec<_>>();
        assert_eq!(batches.len(), 1);
        match &batches[0] {
            SigVerifiedBatch::Votes(aggregates) => {
                assert_eq!(aggregates.len(), 3);
            }
            rest => panic!("unexpected type: {rest:?}"),
        }

        let banned = ctx.banned_pubkeys();
        for (i, (_, sender)) in messages.iter().enumerate() {
            if invalid_indexes.contains(&i) {
                assert!(
                    banned.contains(sender),
                    "invalid sender {i} should be banned"
                );
            } else {
                assert!(
                    !banned.contains(sender),
                    "valid sender {i} should not be banned"
                );
            }
        }
    }

    #[test]
    #[ignore = "PoC: aggregate certificates are refused, see ACCEPT_BLS_CERTIFICATES"]
    fn test_banlist_updates_for_invalid_certificates() {
        let mut ctx = TestContext::new();

        let invalid_indexes = [0usize, 4usize];
        let messages: Vec<_> = (0..5)
            .map(|i| {
                let slot = 10 + i as u64;
                let cert_type = CertificateType::new_unique_notar(slot);
                let mut cert = test_create_base2_certificate(
                    &ctx.bls_keypairs(),
                    ctx.verifier.cluster_info.my_shred_version(),
                    cert_type,
                    &(0..7).collect::<Vec<_>>(),
                );
                if invalid_indexes.contains(&i) {
                    cert.signature = Signature([0; BLS_SIGNATURE_AFFINE_SIZE]);
                }
                (ConsensusMessage::Certificate(cert), Pubkey::new_unique())
            })
            .collect();

        ctx.verifier
            .verify_and_send_datagrams(messages_to_datagrams(
                &messages,
                ctx.verifier.cluster_info.my_shred_version(),
            ))
            .unwrap();
        let batches = ctx.pool_receiver.try_iter().collect::<Vec<_>>();
        assert_eq!(batches.len(), 1);
        match &batches[0] {
            SigVerifiedBatch::Certificates(certs) => {
                assert_eq!(certs.len(), 3);
            }
            rest => panic!("unexpected type: {rest:?}"),
        }

        let banned = ctx.banned_pubkeys();
        for (i, (_, sender)) in messages.iter().enumerate() {
            if invalid_indexes.contains(&i) {
                assert!(
                    banned.contains(sender),
                    "invalid sender {i} should be banned"
                );
            } else {
                assert!(
                    !banned.contains(sender),
                    "valid sender {i} should not be banned"
                );
            }
        }
    }

    #[test]
    #[ignore = "PoC: aggregate certificates are refused, see ACCEPT_BLS_CERTIFICATES"]
    fn generated_certs_are_filtered() {
        let mut ctx = TestContext::new();
        let slot = 1235;
        let cert_type = CertificateType::Finalize(slot);
        ctx.generated_cert_types.insert_cert(cert_type);
        let cert = test_create_base2_certificate(
            &ctx.bls_keypairs(),
            ctx.verifier.cluster_info.my_shred_version(),
            cert_type,
            &(0..ctx.validator_keypairs.len()).collect::<Vec<usize>>(),
        );
        let consensus_message = ConsensusMessage::Certificate(cert);
        let datagrams = messages_to_datagrams(
            &[(consensus_message, Pubkey::new_unique())],
            ctx.verifier.cluster_info.my_shred_version(),
        );
        ctx.verifier.verify_and_send_datagrams(datagrams).unwrap();
        assert_eq!(ctx.verifier.stats.num_generated_certs_received.0, 1);
    }

    #[test]
    fn votes_are_bounded_by_highest_parent_ready() {
        let mut ctx = TestContext::new();
        let highest_parent_ready_slot = 100;
        *ctx.verifier.highest_parent_ready.write().unwrap() = (
            highest_parent_ready_slot,
            // The ParentReady target slot, rather than the parent block's slot, sets the bound.
            Block::new_unique(7),
        );
        let max_vote_slot = highest_parent_ready_slot + MAX_VOTE_SLOT_DISTANCE_FROM_PARENT_READY;
        let first_rejected_vote_slot = max_vote_slot + 1;

        let accepted_vote_rank = 0;
        let accepted_vote = ConsensusMessage::Vote(create_signed_vote_message(
            &ctx.verifier.sharable_banks.root(),
            &ctx.validator_keypairs,
            ctx.verifier.cluster_info.my_shred_version(),
            Vote::new_finalization_vote(max_vote_slot),
            accepted_vote_rank,
        ));
        let rejected_vote_rank = 1;
        let rejected_vote = ConsensusMessage::Vote(create_signed_vote_message(
            &ctx.verifier.sharable_banks.root(),
            &ctx.validator_keypairs,
            ctx.verifier.cluster_info.my_shred_version(),
            Vote::new_skip_vote(first_rejected_vote_slot),
            rejected_vote_rank,
        ));

        // Certificates retain the root-relative bound and are not limited by ParentReady.
        let cert_type = CertificateType::Finalize(first_rejected_vote_slot);
        let cert = test_create_base2_certificate(
            &ctx.bls_keypairs(),
            ctx.verifier.cluster_info.my_shred_version(),
            cert_type,
            &(0..ctx.validator_keypairs.len()).collect::<Vec<usize>>(),
        );
        let cert = ConsensusMessage::Certificate(cert);
        let datagrams = messages_to_datagrams(
            &[
                (
                    accepted_vote,
                    ctx.validator_keypairs[accepted_vote_rank]
                        .node_keypair
                        .pubkey(),
                ),
                (
                    rejected_vote,
                    ctx.validator_keypairs[rejected_vote_rank]
                        .node_keypair
                        .pubkey(),
                ),
                (cert, Pubkey::new_unique()),
            ],
            ctx.verifier.cluster_info.my_shred_version(),
        );
        ctx.verifier.verify_and_send_datagrams(datagrams).unwrap();

        assert_eq!(ctx.verifier.stats.vote_too_far_in_future.0, 1);
        assert_eq!(ctx.verifier.stats.num_keep_vote_failed.0, 1);
        assert_eq!(ctx.verifier.stats.discard_vote_no_epoch_stakes.0, 0);
        assert_eq!(ctx.verifier.stats.vote_stats.senders.pool_sender.sent.0, 1);
        assert_eq!(ctx.verifier.stats.cert_too_far_in_future.0, 0);
        // PoC: the certificate is dropped unread; only the vote goes on.
        assert_eq!(ctx.verifier.stats.cert_stats.pool_sender.sent.0, 0);
        assert_eq!(ctx.pool_receiver.try_iter().count(), 1);
        let mut map = ctx.repair_receiver.try_recv().unwrap();
        assert_eq!(map.len(), 1);
        assert_eq!(
            map.remove(&max_vote_slot).unwrap().as_slice(),
            &[ctx.validator_keypairs[accepted_vote_rank]
                .vote_keypair
                .pubkey()]
        );
        expect_no_receive(&ctx.repair_receiver);
    }

    #[test]
    fn genesis_votes_bypass_future_bound_during_migration() {
        let mut ctx = TestContext::new();
        let highest_parent_ready_slot = 100;
        *ctx.verifier.highest_parent_ready.write().unwrap() = (
            highest_parent_ready_slot,
            Block {
                slot: highest_parent_ready_slot,
                block_id: Hash::new_unique(),
            },
        );
        let max_vote_slot = highest_parent_ready_slot + MAX_VOTE_SLOT_DISTANCE_FROM_PARENT_READY;
        let migration_slot = ctx.verifier.migration_status.record_feature_activation(200);
        let genesis_slot = migration_slot.saturating_sub(1);
        assert!(genesis_slot > max_vote_slot);

        let genesis_block = Block {
            slot: genesis_slot,
            block_id: Hash::new_unique(),
        };
        ctx.verifier
            .migration_status
            .set_genesis_block(genesis_block);
        let genesis_vote_rank = 0;
        let genesis_vote = ConsensusMessage::Vote(create_signed_vote_message(
            &ctx.verifier.sharable_banks.root(),
            &ctx.validator_keypairs,
            ctx.verifier.cluster_info.my_shred_version(),
            Vote::new_genesis_vote(genesis_block),
            genesis_vote_rank,
        ));

        // Normal votes remain bounded by ParentReady even when they target the exact block.
        let normal_vote_rank = 1;
        let normal_vote = ConsensusMessage::Vote(create_signed_vote_message(
            &ctx.verifier.sharable_banks.root(),
            &ctx.validator_keypairs,
            ctx.verifier.cluster_info.my_shred_version(),
            Vote::new_notarization_vote(genesis_block),
            normal_vote_rank,
        ));

        // The migration slot itself cannot be the Genesis slot.
        let different_slot_genesis_vote_rank = 2;
        let different_slot_genesis_vote = ConsensusMessage::Vote(create_signed_vote_message(
            &ctx.verifier.sharable_banks.root(),
            &ctx.validator_keypairs,
            ctx.verifier.cluster_info.my_shred_version(),
            Vote::new_genesis_vote(Block {
                slot: migration_slot,
                block_id: genesis_block.block_id,
            }),
            different_slot_genesis_vote_rank,
        ));

        // The Genesis exception does not require the locally discovered block's hash either.
        let different_hash_genesis_vote_rank = 3;
        let different_hash_genesis_vote = ConsensusMessage::Vote(create_signed_vote_message(
            &ctx.verifier.sharable_banks.root(),
            &ctx.validator_keypairs,
            ctx.verifier.cluster_info.my_shred_version(),
            Vote::new_genesis_vote(Block {
                slot: genesis_slot,
                block_id: Hash::new_unique(),
            }),
            different_hash_genesis_vote_rank,
        ));

        let datagrams = messages_to_datagrams(
            &[
                (
                    genesis_vote,
                    ctx.validator_keypairs[genesis_vote_rank]
                        .node_keypair
                        .pubkey(),
                ),
                (
                    normal_vote,
                    ctx.validator_keypairs[normal_vote_rank]
                        .node_keypair
                        .pubkey(),
                ),
                (
                    different_slot_genesis_vote,
                    ctx.validator_keypairs[different_slot_genesis_vote_rank]
                        .node_keypair
                        .pubkey(),
                ),
                (
                    different_hash_genesis_vote,
                    ctx.validator_keypairs[different_hash_genesis_vote_rank]
                        .node_keypair
                        .pubkey(),
                ),
            ],
            ctx.verifier.cluster_info.my_shred_version(),
        );
        ctx.verifier.verify_and_send_datagrams(datagrams).unwrap();

        assert_eq!(ctx.verifier.stats.vote_too_far_in_future.0, 2);
        assert_eq!(ctx.verifier.stats.vote_stats.senders.pool_sender.sent.0, 2);
        let batches = ctx.pool_receiver.try_iter().collect::<Vec<_>>();
        assert_eq!(batches.len(), 2);
        let aggregates = batches
            .into_iter()
            .flat_map(|batch| match batch {
                SigVerifiedBatch::Votes(aggregates) => aggregates,
                rest => panic!("unexpected type: {rest:?}"),
            })
            .collect::<Vec<_>>();
        assert_eq!(aggregates.len(), 2);
        assert!(
            aggregates
                .iter()
                .all(|aggregate| aggregate.vote().is_genesis_vote())
        );
        expect_no_receive(&ctx.repair_receiver);
    }

    #[test]
    fn max_admitted_vote_slot_handles_startup_and_overflow() {
        assert_eq!(max_admitted_vote_slot(500, 0, 0), 540);
        assert_eq!(max_admitted_vote_slot(0, Slot::MAX, 0), Slot::MAX);
        // A node that is far behind follows the finalizations it observes.
        assert_eq!(max_admitted_vote_slot(0, 1, 41), 81);
    }

    #[test]
    #[ignore = "PoC: aggregate certificates are refused, see ACCEPT_BLS_CERTIFICATES"]
    fn certs_too_far_in_future_are_dropped() {
        let mut ctx = TestContext::new();
        let slot = ctx.verifier.sharable_banks.root().slot() + NUM_SLOTS_FOR_VERIFY + 1;
        let cert_type = CertificateType::Finalize(slot);
        let cert = test_create_base2_certificate(
            &ctx.bls_keypairs(),
            ctx.verifier.cluster_info.my_shred_version(),
            cert_type,
            &(0..ctx.validator_keypairs.len()).collect::<Vec<usize>>(),
        );
        let cert = ConsensusMessage::Certificate(cert);
        let datagrams = messages_to_datagrams(
            &[(cert, Pubkey::new_unique())],
            ctx.verifier.cluster_info.my_shred_version(),
        );
        ctx.verifier.verify_and_send_datagrams(datagrams).unwrap();

        assert_eq!(ctx.verifier.stats.cert_too_far_in_future.0, 1);
        expect_no_receive(&ctx.pool_receiver);
    }

    fn messages_to_datagrams(
        messages: &[(ConsensusMessage, Pubkey)],
        shred_version: u16,
    ) -> Vec<Datagram> {
        messages
            .iter()
            .map(|(message, peer_pubkey)| message_to_datagram(message, shred_version, *peer_pubkey))
            .collect()
    }
}
