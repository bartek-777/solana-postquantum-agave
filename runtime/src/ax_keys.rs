//! Proof of concept: validators' Ax key tables and key roots on chain.
//!
//! The Alpenglow white paper (v1.2, section 5.2) has each validator commit a
//! root of its one-time keys on chain before every epoch and send the keys to
//! every other validator in advance. Here:
//!
//! * the whole table for the first key period is written into an account at
//!   genesis, so every validator can read it;
//! * for each later period a validator commits the Merkle root of its table
//!   in the footer of a block it leads, and [`commit_key_root`] records it in
//!   that validator's roots account; the keys themselves travel as chunks
//!   that are checked against the recorded root (`agave_ax_sig::rotation`).
//!
//! Validators that join after genesis are not handled.
//!
//! The same program keeps the slashing ledger: proven double block
//! commitments, reported with the program's ReportNotarization instruction.
//! [`apply_slashing`] takes the stake at the next epoch boundary.

use {
    crate::bank::Bank,
    agave_votor_messages::ax::{
        self, key_table_address, key_table_owner, KeyTable, AX_SEED_DERIVE_MESSAGE,
    },
    solana_account::{
        state_traits::StateMutWincode as _, Account, AccountSharedData, ReadableAccount,
        WritableAccount,
    },
    solana_stake_interface::state::StakeStateV2,
    solana_genesis_config::GenesisConfig,
    solana_keypair::Keypair,
    solana_pubkey::Pubkey,
    solana_signer::Signer,
    std::sync::atomic::{AtomicU32, Ordering},
};

/// PoC: key roots recorded in a bank, across all banks in this process (a
/// root is counted once by its leader and once by every validator that
/// replays the block). Lets cluster tests see that commitments happen.
pub static AX_KEY_ROOTS_RECORDED: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

/// Environment variable that sets the key period length written into new
/// genesis configs, in slots (default: the paper's 18,000). A full-length
/// table takes about 150 CPU-seconds to generate per validator, which is
/// too slow for unit tests that build many genesis configs; short periods
/// also let experiments cross key rotations quickly.
pub const GENESIS_KEY_PERIOD_ENV: &str = "AX_GENESIS_KEY_PERIOD_SLOTS";

static GENESIS_KEY_PERIOD_SLOTS: std::sync::LazyLock<AtomicU32> = std::sync::LazyLock::new(|| {
    AtomicU32::new(
        std::env::var(GENESIS_KEY_PERIOD_ENV)
            .ok()
            .and_then(|value| value.parse().ok())
            .filter(|slots| *slots > 0)
            .unwrap_or(ax::DEFAULT_KEY_TABLE_SLOTS),
    )
});

/// Sets the key period length written into genesis configs created after
/// this call. Every validator of a cluster reads the length back from its
/// genesis key table, so this only matters to whoever creates the genesis.
/// Tests use short periods to cross several key rotations quickly.
pub fn set_genesis_key_period_slots(slots: u32) {
    assert!(slots > 0);
    GENESIS_KEY_PERIOD_SLOTS.store(slots, Ordering::Relaxed);
}

/// Address of the cluster's key config account (the key period length).
pub fn key_config_address() -> Pubkey {
    Pubkey::new_from_array(ax::config_address())
}

/// Adds the key config account: 20 bytes holding the key period length,
/// which programs and tools read instead of a validator's whole key table.
pub fn add_key_config_to_genesis(genesis_config: &mut GenesisConfig, period_slots: u32) {
    let data = ax::table_header(period_slots).to_vec();
    genesis_config.add_account(
        key_config_address(),
        Account {
            lamports: genesis_config.rent.minimum_balance(data.len()).max(1),
            data,
            owner: key_table_owner::ID,
            executable: false,
            rent_epoch: u64::MAX,
        }
        .into(),
    );
}

/// Address of the account that records proven equivocations until the next
/// epoch boundary.
pub fn slashing_ledger_address() -> Pubkey {
    Pubkey::new_from_array(ax::finality::slashing::ledger_address())
}

/// Adds the (empty) slashing ledger account. It exists from genesis so that
/// reporting an offense never creates lamports.
pub fn add_slashing_ledger_to_genesis(genesis_config: &mut GenesisConfig) {
    let data = ax::finality::slashing::Ledger::default().to_bytes();
    genesis_config.add_account(
        slashing_ledger_address(),
        Account {
            lamports: genesis_config.rent.minimum_balance(data.len()).max(1),
            data,
            owner: key_table_owner::ID,
            executable: false,
            rent_epoch: u64::MAX,
        }
        .into(),
    );
}

/// PoC: lamports burned by slashing in this process, across all banks (a
/// penalty is counted once by every validator that crosses the boundary).
pub static SLASHED_LAMPORTS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// What [`apply_slashing`] did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SlashingOutcome {
    /// Offenses judged (and cleared from the ledger).
    pub offenses: usize,
    /// Share of the offenders' stake taken, in parts per billion.
    pub fraction_ppb: u64,
    /// Stake accounts reduced.
    pub stake_accounts: usize,
    /// Lamports burned.
    pub burned: u64,
}

/// Takes the stake of validators with a recorded offense. Called for the
/// first bank of an epoch, before the new epoch's stakes are computed, by
/// the leader and by every validator that replays the block.
///
/// The paper only says that committing to two blocks is "a slashable
/// offense"; the amount follows SIMD-0212 (see
/// `agave_ax_sig::finality::slashing::slashed_fraction`): the share grows
/// with the square of the offending stake, nothing is taken below a line,
/// and it applies to every delegation of the offending vote account. The
/// lamports are burned; nobody is paid for reporting.
pub(crate) fn apply_slashing(bank: &Bank, parent_epoch: u64) -> SlashingOutcome {
    use ax::finality::slashing::{self, Ledger};
    let address = slashing_ledger_address();
    let Some(mut ledger_account) = bank.get_account(&address) else {
        return SlashingOutcome::default();
    };
    if *ledger_account.owner() != key_table_owner::ID {
        return SlashingOutcome::default();
    }
    let Some(mut ledger) = Ledger::from_bytes(ledger_account.data()) else {
        return SlashingOutcome::default();
    };
    if ledger.offenses.is_empty() {
        return SlashingOutcome::default();
    }
    // Stake as it counted in consensus during the epoch that just ended.
    let Some(vote_accounts) = bank.epoch_vote_accounts(parent_epoch) else {
        return SlashingOutcome::default();
    };
    let stakes: Vec<u64> = vote_accounts.values().map(|(stake, _)| *stake).collect();
    let mut offenders: std::collections::BTreeMap<Pubkey, u64> = Default::default();
    for offense in &ledger.offenses {
        *offenders.entry(Pubkey::new_from_array(offense.validator)).or_default() += 1;
    }
    let offenses: Vec<(u64, u64)> = offenders
        .iter()
        .map(|(validator, count)| {
            (vote_accounts.get(validator).map(|(stake, _)| *stake).unwrap_or(0), *count)
        })
        .collect();
    let fraction_ppb = slashing::slashed_fraction(&stakes, &offenses);
    let mut outcome = SlashingOutcome {
        offenses: ledger.offenses.len(),
        fraction_ppb,
        ..SlashingOutcome::default()
    };
    if fraction_ppb > 0 {
        // Collect first: storing an account updates the stakes cache.
        // Stake that left before the epoch of the offense is out of reach;
        // stake that began to leave during it is not.
        let mut delegations: Vec<(Pubkey, AccountSharedData, StakeStateV2)> = bank
            .stake_accounts_delegated(|delegation| {
                offenders.contains_key(&delegation.voter_pubkey)
                    && delegation.deactivation_epoch >= parent_epoch
            });
        delegations.sort_unstable_by_key(|(address, _, _)| *address);
        for (stake_address, mut account, state) in delegations {
            let StakeStateV2::Stake(meta, mut stake, flags) = state else {
                continue;
            };
            let cut = (u128::from(stake.delegation.stake) * u128::from(fraction_ppb)
                / u128::from(slashing::PPB)) as u64;
            let cut = cut.min(account.lamports());
            if cut == 0 {
                continue;
            }
            stake.delegation.stake = stake.delegation.stake.saturating_sub(cut);
            account.set_lamports(account.lamports() - cut);
            if account.set_state(&StakeStateV2::Stake(meta, stake, flags)).is_err() {
                continue;
            }
            bank.store_account_and_update_capitalization(&stake_address, &account);
            outcome.stake_accounts += 1;
            outcome.burned += cut;
        }
    }
    // Judged once: offenses below the line are not carried over.
    ledger.offenses.clear();
    ledger_account.set_data_from_slice(&ledger.to_bytes());
    bank.store_account(&address, &ledger_account);
    SLASHED_LAMPORTS.fetch_add(outcome.burned, Ordering::Relaxed);
    log::warn!(
        "slashing at the start of epoch {}: {} offense(s) by {} validator(s), {} ppb of their \
         stake, {} lamports burned from {} stake account(s)",
        bank.epoch(),
        outcome.offenses,
        offenders.len(),
        outcome.fraction_ppb,
        outcome.burned,
        outcome.stake_accounts,
    );
    outcome
}

/// Adds the first-period key table account for a validator whose authorized
/// voter is `authorized_voter_keypair`. Later periods are handed over by the
/// validator itself; see `agave_ax_sig::rotation`.
pub fn add_key_table_to_genesis(
    genesis_config: &mut GenesisConfig,
    vote_account: &Pubkey,
    authorized_voter_keypair: &Keypair,
) {
    let seed =
        ax::seed_from_voter_secret(&authorized_voter_keypair.derive_secret(AX_SEED_DERIVE_MESSAGE));
    let period_slots = GENESIS_KEY_PERIOD_SLOTS.load(Ordering::Relaxed);
    let signer = ax::new_signer(seed, vote_account, period_slots);
    add_slashing_ledger_to_genesis(genesis_config);
    add_key_config_to_genesis(genesis_config, period_slots);
    // The account that records this validator's roots for later periods. It
    // exists from genesis so that committing a root never creates lamports.
    // It starts with the roots of the first later periods: a validator can
    // only commit a root in a block it leads, and it may not lead one before
    // the second period's keys are needed. Generating a table costs time in
    // proportion to the period length, so long periods get one root and
    // short (test) periods get as many as may be committed ahead.
    let genesis_roots =
        u64::from(ax::DEFAULT_KEY_TABLE_SLOTS / period_slots).clamp(1, ax::KEY_ROOTS_AHEAD);
    // Period 0's root is recorded too: validators read that table from its
    // account, but an outside verifier of a finalization proof checks single
    // keys against the root.
    let first_table = signer.key_table(0);
    let mut roots = vec![(0u64, ax::table_root(&first_table))];
    roots.extend((1..=genesis_roots).map(|period| (period, ax::table_root(&signer.key_table(period)))));
    let roots_data = ax::finality::key_roots_data(&roots);
    genesis_config.add_account(
        key_roots_address(vote_account),
        Account {
            lamports: genesis_config.rent.minimum_balance(roots_data.len()).max(1),
            data: roots_data,
            owner: key_table_owner::ID,
            executable: false,
            rent_epoch: u64::MAX,
        }
        .into(),
    );
    let data = first_table.to_bytes();
    genesis_config.add_account(
        key_table_address(vote_account),
        Account {
            // Test clusters often use free rent; an account with zero lamports
            // does not exist as far as the bank is concerned.
            lamports: genesis_config.rent.minimum_balance(data.len()).max(1),
            data,
            owner: key_table_owner::ID,
            executable: false,
            rent_epoch: u64::MAX,
        }
        .into(),
    );
}

/// Reads a validator's first-period key table from `bank`, if it has one.
pub fn load_key_table(bank: &Bank, vote_account: &Pubkey) -> Option<KeyTable> {
    let account = bank.get_account(&key_table_address(vote_account))?;
    (*account.owner() == key_table_owner::ID)
        .then(|| KeyTable::from_bytes(account.data()))
        .flatten()
}

use ax::finality::{KEY_ROOTS_ACCOUNT_LEN, KEY_ROOT_ENTRIES, KEY_ROOT_ENTRY_LEN};
const _: () = assert!(KEY_ROOT_ENTRIES as u64 > ax::KEY_ROOTS_AHEAD + 1);
/// Marks a key root commitment at the end of a block footer's user agent
/// bytes. PoC shortcut: a dedicated footer field would be the proper place.
const USER_AGENT_ROOT_MARKER: &[u8] = b"\0AXROOT";

/// Address of the account that records the key-table roots a validator has
/// committed (white paper v1.2, section 5.2: the root "is committed on chain
/// before epoch e starts"). The layout is in `agave_ax_sig::finality`, so
/// that outside verifiers can read it.
pub fn key_roots_address(vote_account: &Pubkey) -> Pubkey {
    Pubkey::new_from_array(ax::finality::key_roots_address(&vote_account.to_bytes()))
}

/// The key period length of the cluster, read from a validator's genesis
/// key table header without copying the table.
pub fn key_period_slots(bank: &Bank, vote_account: &Pubkey) -> Option<u32> {
    // The cluster's key config account; a validator that joined after
    // genesis has no key table account of its own.
    let from = |address: &Pubkey| {
        let account = bank.get_account(address)?;
        (*account.owner() == key_table_owner::ID)
            .then(|| ax::table_header_slots(account.data()))
            .flatten()
    };
    from(&key_config_address()).or_else(|| from(&key_table_address(vote_account)))
}

/// The root `vote_account` committed on chain for `period`, as of `bank`.
pub fn committed_key_root(bank: &Bank, vote_account: &Pubkey, period: u64) -> Option<[u8; 24]> {
    let account = bank.get_account(&key_roots_address(vote_account))?;
    if *account.owner() != key_table_owner::ID {
        return None;
    }
    ax::finality::parse_key_roots(account.data())
        .into_iter()
        .find(|(entry_period, _)| *entry_period == period)
        .map(|(_, root)| root)
}

/// Records the leader's commitment to the root of its key table for
/// `period`. Accepted only for one of the [`ax::KEY_ROOTS_AHEAD`] periods
/// after the one `bank`'s slot is in, and only once per period; anything
/// else is ignored. Roots of periods that are over are dropped. Returns
/// whether the bank changed. Leader and replaying validators must both call
/// this for a block, or their bank hashes differ.
pub fn commit_key_root(bank: &Bank, vote_account: &Pubkey, period: u64, root: [u8; 24]) -> bool {
    let Some(period_slots) = key_period_slots(bank, vote_account) else {
        return false;
    };
    let current = bank.slot() / u64::from(period_slots);
    let address = key_roots_address(vote_account);
    let Some(mut account) = bank.get_account(&address) else {
        return false;
    };
    if *account.owner() != key_table_owner::ID || account.data().len() != KEY_ROOTS_ACCOUNT_LEN {
        return false;
    }
    let Some(updated) = ax::finality::add_key_root(
        account.data(),
        current,
        ax::KEY_ROOTS_AHEAD,
        period,
        root,
    ) else {
        return false;
    };
    account.set_data_from_slice(&updated);
    bank.store_account(&address, &account);
    AX_KEY_ROOTS_RECORDED.fetch_add(1, Ordering::Relaxed);
    true
}

/// Appends a key root commitment to a footer's user agent bytes.
pub fn append_root_to_user_agent(user_agent: &mut Vec<u8>, period: u64, root: &[u8; 24]) {
    // The footer allows 255 bytes.
    user_agent.truncate(255 - USER_AGENT_ROOT_MARKER.len() - KEY_ROOT_ENTRY_LEN);
    user_agent.extend_from_slice(USER_AGENT_ROOT_MARKER);
    user_agent.extend_from_slice(&period.to_le_bytes());
    user_agent.extend_from_slice(root);
}

/// Reads a key root commitment from the end of a footer's user agent bytes.
pub fn root_from_user_agent(user_agent: &[u8]) -> Option<(u64, [u8; 24])> {
    let tail_len = USER_AGENT_ROOT_MARKER.len() + KEY_ROOT_ENTRY_LEN;
    let tail = user_agent.get(user_agent.len().checked_sub(tail_len)?..)?;
    let entry = tail.strip_prefix(USER_AGENT_ROOT_MARKER)?;
    Some((
        u64::from_le_bytes(entry[..8].try_into().unwrap()),
        entry[8..].try_into().unwrap(),
    ))
}

#[cfg(test)]
mod tests {
    use {
        super::*,
        crate::genesis_utils::{
            create_genesis_config_with_vote_accounts_and_cluster_type, ValidatorVoteKeypairs,
        },
        agave_feature_set::FeatureSet,
        solana_cluster_type::ClusterType,
        solana_leader_schedule::SlotLeader,
    };

    // The genesis key period length is process-wide; tests that depend on
    // it must not overlap.
    static PERIOD_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn alpenglow_genesis_publishes_every_validators_key_table() {
        let _guard = PERIOD_LOCK.lock().unwrap();
        // Whatever the environment says, this test is about the default.
        set_genesis_key_period_slots(ax::DEFAULT_KEY_TABLE_SLOTS);
        let keypairs: Vec<_> = (0..3).map(|_| ValidatorVoteKeypairs::new_rand()).collect();
        let genesis = create_genesis_config_with_vote_accounts_and_cluster_type(
            1_000_000_000_000,
            &keypairs,
            vec![10_000_000_000; 3],
            ClusterType::Development,
            &FeatureSet::all_enabled(),
            true,
        )
        .genesis_config;
        let bank = Bank::new_for_tests(&genesis);
        for keypair in &keypairs {
            let vote_account = keypair.vote_keypair.pubkey();
            assert!(
                genesis.accounts.contains_key(&key_table_address(&vote_account)),
                "key table account missing from genesis"
            );
            let table = load_key_table(&bank, &vote_account).expect("key table readable from bank");
            assert_eq!(table.slots(), ax::DEFAULT_KEY_TABLE_SLOTS);
            // No elliptic-curve key names or sits in a validator's accounts:
            // node, vote and stake addresses are Falcon key hashes, and the
            // vote account field upstream uses for a BLS key holds the
            // account's tag (first byte zero: never a compressed key).
            assert!(keypair.node_keypair.is_falcon());
            assert!(keypair.vote_keypair.is_falcon());
            assert!(keypair.stake_keypair.is_falcon());
            let tag = bank
                .get_vote_account(&vote_account)
                .unwrap()
                .vote_state_view()
                .bls_pubkey_compressed()
                .unwrap();
            assert_eq!(tag, ax::voter_key_id(&vote_account.to_bytes()));
            assert_eq!(tag[0], 0);
            // The validator is in the ranking although no key was read.
            assert!(bank
                .epoch_stakes(0)
                .unwrap()
                .bls_pubkey_to_rank_map()
                .get_rank_for_vote_pubkey(&vote_account)
                .is_some());
            // The table matches what the validator will sign with.
            let seed = ax::seed_from_voter_secret(
                &keypair.vote_keypair.derive_secret(AX_SEED_DERIVE_MESSAGE),
            );
            let signer = ax::new_signer(seed, &vote_account, table.slots());
            let vote = agave_votor_messages::vote::Vote::new_skip_vote(7);
            let proof = ax::sign_vote(&signer, vote, 1).unwrap();
            assert!(ax::verify_vote(&table, &vote_account, vote, 1, &proof));
        }
    }

    /// A notarization vote of `keypairs` for `block` in `slot`, with the
    /// proof that its one-time key is under the validator's key root. A
    /// fresh signer each time: an honest signer refuses a second vote.
    fn notarize_vote(
        keypairs: &ValidatorVoteKeypairs,
        slot: u64,
        block: &[u8; 32],
        shred_version: u16,
        period_slots: u32,
    ) -> ax::finality::SignerProof {
        let vote_account = keypairs.vote_keypair.pubkey();
        let seed = ax::seed_from_voter_secret(
            &keypairs.vote_keypair.derive_secret(AX_SEED_DERIVE_MESSAGE),
        );
        let signer = ax::new_signer(seed, &vote_account, period_slots);
        let message = ax::finality::notarize_message(slot, block, shred_version);
        let proof = signer.sign_vote(ax::VoteKind::Notarize, slot, &message).unwrap();
        let table = signer.key_table(slot / u64::from(period_slots));
        let (key, path) = ax::KeyTree::build(&table)
            .key_proof(&table, (slot % u64::from(period_slots)) as u32, proof[0])
            .unwrap();
        ax::finality::SignerProof { validator: vote_account.to_bytes(), proof, key, path }
    }

    #[test]
    fn a_double_block_commitment_is_reported_and_slashed_at_the_epoch_boundary() {
        use {
            ax::finality::{registry, slashing},
            solana_instruction::{AccountMeta, Instruction},
            solana_instruction_error::InstructionError,
            solana_transaction::Transaction,
            solana_transaction_error::TransactionError,
        };
        const PERIOD: u32 = 16;
        const SHRED_VERSION: u16 = 77;
        let _guard = PERIOD_LOCK.lock().unwrap();
        let keypairs: Vec<_> = (0..4).map(|_| ValidatorVoteKeypairs::new_rand()).collect();
        set_genesis_key_period_slots(PERIOD);
        // Three large validators and a small one that will offend. Its
        // stake, weighted ten times, is above the line (the stake of the
        // smallest validator in the smallest set holding over a third).
        let sol = 1_000_000_000u64;
        let genesis_info = create_genesis_config_with_vote_accounts_and_cluster_type(
            1_000 * sol,
            &keypairs,
            vec![30 * sol, 30 * sol, 30 * sol, 4 * sol],
            ClusterType::Development,
            &FeatureSet::all_enabled(),
            true,
        );
        set_genesis_key_period_slots(ax::DEFAULT_KEY_TABLE_SLOTS);
        drop(_guard);
        let genesis = &genesis_info.genesis_config;
        let reporter = &genesis_info.mint_keypair;
        let (bank, _bank_forks) = Bank::new_with_bank_forks_for_tests(genesis);
        let ledger = |bank: &Bank| {
            slashing::Ledger::from_bytes(bank.get_account(&slashing_ledger_address()).unwrap().data())
                .unwrap()
        };
        assert_eq!(ledger(&bank), slashing::Ledger::default());
        let bank = Bank::new_from_parent(bank, SlotLeader::default(), 10);

        let offender = &keypairs[3];
        let report = |bank: &Bank, keypairs: &ValidatorVoteKeypairs, slot: u64, block: [u8; 32]| {
            let vote_account = keypairs.vote_keypair.pubkey();
            let vote = notarize_vote(keypairs, slot, &block, SHRED_VERSION, PERIOD);
            let instruction = Instruction::new_with_bytes(
                key_table_owner::ID,
                &registry::encode(&registry::Instruction::ReportNotarization {
                    slot,
                    shred_version: SHRED_VERSION,
                    block_id: block,
                    signer: slashing::encode_signer(&vote),
                }),
                vec![
                    AccountMeta::new(reporter.pubkey(), true),
                    AccountMeta::new(slashing_ledger_address(), false),
                    AccountMeta::new_readonly(vote_account, false),
                    AccountMeta::new_readonly(key_roots_address(&vote_account), false),
                    AccountMeta::new_readonly(key_config_address(), false),
                ],
            );
            // A repeated report would otherwise be the same transaction.
            bank.register_unique_recent_blockhash_for_test();
            bank.process_transaction(&Transaction::new_signed_with_payer(
                &[instruction],
                Some(&reporter.pubkey()),
                &[reporter],
                bank.last_blockhash(),
            ))
        };
        let custom = |code| Err(TransactionError::InstructionError(0, InstructionError::Custom(code)));

        // One vote is held; an honest validator's single vote stays that.
        assert_eq!(report(&bank, offender, 5, [1; 32]), Ok(()));
        assert_eq!(report(&bank, &keypairs[0], 5, [1; 32]), Ok(()));
        assert_eq!(ledger(&bank).pending.len(), 2);
        assert!(ledger(&bank).offenses.is_empty());
        // The same vote again is nothing new; a slot that has not come yet
        // cannot be reported.
        assert_eq!(report(&bank, offender, 5, [1; 32]), custom(2));
        assert_eq!(report(&bank, offender, 11, [1; 32]), custom(4));
        // The second vote for another block is the offense.
        assert_eq!(report(&bank, offender, 5, [2; 32]), Ok(()));
        let recorded = ledger(&bank);
        assert_eq!(recorded.pending.len(), 1);
        assert_eq!(
            recorded.offenses,
            vec![slashing::Offense {
                validator: offender.vote_keypair.pubkey().to_bytes(),
                slot: 5,
                reported_epoch: 0,
            }]
        );
        assert_eq!(report(&bank, offender, 5, [3; 32]), custom(2));

        // Nothing has moved yet.
        let stake_of = |bank: &Bank, keypairs: &ValidatorVoteKeypairs| {
            let account = bank.get_account(&keypairs.stake_keypair.pubkey()).unwrap();
            let StakeStateV2::Stake(_, stake, _) = account.state().unwrap() else {
                panic!("not a stake account")
            };
            (account.lamports(), stake.delegation.stake)
        };
        let before: Vec<_> = keypairs.iter().map(|k| stake_of(&bank, k)).collect();
        let capitalization = bank.capitalization();
        let stakes: Vec<u64> =
            bank.epoch_vote_accounts(0).unwrap().values().map(|(stake, _)| *stake).collect();
        let offender_stake = bank.epoch_vote_accounts(0).unwrap()
            [&offender.vote_keypair.pubkey()]
            .0;
        let fraction = slashing::slashed_fraction(&stakes, &[(offender_stake, 1)]);
        // (3 * (40 - 30) / 94)^2: about 10.2%.
        assert!((100_000_000..104_000_000).contains(&fraction), "{fraction}");
        let expected_cut =
            (u128::from(before[3].1) * u128::from(fraction) / u128::from(slashing::PPB)) as u64;

        // The first bank of the next epoch takes the stake and burns it.
        let first_slot = bank.epoch_schedule().get_first_slot_in_epoch(1);
        let burned_before = SLASHED_LAMPORTS.load(Ordering::Relaxed);
        let bank = Bank::new_from_parent(std::sync::Arc::new(bank), SlotLeader::default(), first_slot);
        assert_eq!(bank.epoch(), 1);
        assert!(SLASHED_LAMPORTS.load(Ordering::Relaxed) >= burned_before + expected_cut);
        let after: Vec<_> = keypairs.iter().map(|k| stake_of(&bank, k)).collect();
        assert_eq!(after[..3], before[..3], "honest validators keep their stake");
        assert_eq!(after[3], (before[3].0 - expected_cut, before[3].1 - expected_cut));
        assert!(expected_cut > 0);
        assert!(ledger(&bank).offenses.is_empty(), "judged once");
        // The lamports are gone from the supply (new rewards aside: they
        // are distributed in later slots).
        assert!(bank.capitalization() <= capitalization - expected_cut + 1_000_000);
        assert!(bank.capitalization() < capitalization);
        // A second boundary takes nothing more.
        let next = bank.epoch_schedule().get_first_slot_in_epoch(2);
        let bank = Bank::new_from_parent(std::sync::Arc::new(bank), SlotLeader::default(), next);
        assert_eq!(stake_of(&bank, &keypairs[3]).1, after[3].1);
    }

    /// PoC: the chain has no elliptic-curve programs. The three signature
    /// precompiles and the two ZK ElGamal proof programs are not accounts
    /// of a new chain, and a transaction that calls one does not execute.
    #[test]
    fn elliptic_curve_programs_do_not_exist() {
        use {
            solana_instruction::Instruction, solana_transaction::Transaction,
            solana_transaction_error::TransactionError,
        };
        let _guard = PERIOD_LOCK.lock().unwrap();
        set_genesis_key_period_slots(16);
        let keypairs = vec![ValidatorVoteKeypairs::new_rand()];
        let genesis_info = create_genesis_config_with_vote_accounts_and_cluster_type(
            1_000_000_000_000,
            &keypairs,
            vec![10_000_000_000],
            ClusterType::Development,
            &FeatureSet::all_enabled(),
            true,
        );
        set_genesis_key_period_slots(ax::DEFAULT_KEY_TABLE_SLOTS);
        drop(_guard);
        let (bank, _bank_forks) =
            Bank::new_with_bank_forks_for_tests(&genesis_info.genesis_config);
        let payer = &genesis_info.mint_keypair;
        let gone = [
            ("Ed25519 signature check", solana_sdk_ids::ed25519_program::id()),
            ("secp256k1 signature check", solana_sdk_ids::secp256k1_program::id()),
            ("secp256r1 signature check", solana_sdk_ids::secp256r1_program::id()),
            ("ZK ElGamal proof program", solana_sdk_ids::zk_elgamal_proof_program::id()),
            ("ZK Token proof program", solana_sdk_ids::zk_token_proof_program::id()),
        ];
        for (name, program) in gone {
            assert!(bank.get_account(&program).is_none(), "{name} has an account");
            bank.register_unique_recent_blockhash_for_test();
            let result = bank.process_transaction(&Transaction::new_signed_with_payer(
                &[Instruction::new_with_bytes(program, &[0; 16], vec![])],
                Some(&payer.pubkey()),
                &[payer],
                bank.last_blockhash(),
            ));
            assert_eq!(result, Err(TransactionError::ProgramAccountNotFound), "{name}");
        }
        // The programs of this fork and the system program are there.
        for program in [key_table_owner::ID, solana_sdk_ids::system_program::id()] {
            assert!(bank.get_account(&program).is_some());
        }
        // Programs can still mention the elliptic-curve syscalls, but with
        // every feature on each of them is the refusal; hashes and the rest
        // are the real thing.
        let features = FeatureSet::all_enabled().runtime_features();
        let environment = solana_syscalls::create_program_runtime_environment(
            &features,
            &solana_program_runtime::execution_budget::SVMTransactionExecutionBudget::new_with_defaults(
                features.raise_cpi_nesting_limit_to_8,
            ),
            false,
            false,
        )
        .unwrap();
        for name in [
            "sol_secp256k1_recover",
            "sol_curve_validate_point",
            "sol_curve_group_op",
            "sol_curve_multiscalar_mul",
            "sol_curve_decompress",
            "sol_curve_pairing_map",
            "sol_alt_bn128_group_op",
            "sol_alt_bn128_compression",
        ] {
            assert_eq!(
                solana_syscalls::is_refused_elliptic_curve_syscall(&environment, name),
                Some(true),
                "{name}"
            );
        }
        for name in ["sol_sha256", "sol_keccak256", "sol_poseidon", "sol_create_program_address"] {
            assert_eq!(
                solana_syscalls::is_refused_elliptic_curve_syscall(&environment, name),
                Some(false),
                "{name}"
            );
        }
    }

    #[test]
    fn key_roots_are_recorded_once_and_only_for_coming_periods() {
        let _guard = PERIOD_LOCK.lock().unwrap();
        let keypairs: Vec<_> = (0..2).map(|_| ValidatorVoteKeypairs::new_rand()).collect();
        set_genesis_key_period_slots(16);
        let genesis = create_genesis_config_with_vote_accounts_and_cluster_type(
            1_000_000_000_000,
            &keypairs,
            vec![10_000_000_000; 2],
            ClusterType::Development,
            &FeatureSet::all_enabled(),
            true,
        )
        .genesis_config;
        set_genesis_key_period_slots(ax::DEFAULT_KEY_TABLE_SLOTS);
        drop(_guard);
        let (bank, _bank_forks) = Bank::new_with_bank_forks_for_tests(&genesis);
        let vote_account = keypairs[0].vote_keypair.pubkey();
        assert_eq!(key_period_slots(&bank, &vote_account), Some(16));
        // With short periods genesis holds the roots of periods 1 to
        // KEY_ROOTS_AHEAD; they match the tables the validator will generate.
        let seed = ax::seed_from_voter_secret(
            &keypairs[0].vote_keypair.derive_secret(AX_SEED_DERIVE_MESSAGE),
        );
        let signer = ax::new_signer(seed, &vote_account, 16);
        for period in 0..=ax::KEY_ROOTS_AHEAD {
            assert_eq!(
                committed_key_root(&bank, &vote_account, period),
                Some(ax::table_root(&signer.key_table(period)))
            );
            assert!(!commit_key_root(&bank, &vote_account, period, [7; 24]));
        }
        // Both key accounts sit at the system program's "address with
        // seed" of the vote account under the key registry program, which
        // is what lets a validator that was not in genesis create them.
        assert_eq!(
            key_roots_address(&vote_account),
            Pubkey::create_with_seed(&vote_account, "ax-key-roots", &key_table_owner::ID).unwrap()
        );
        assert_eq!(
            key_table_address(&vote_account),
            Pubkey::create_with_seed(&vote_account, "ax-key-table", &key_table_owner::ID).unwrap()
        );
        // Slot 0 is in period 0: nothing beyond KEY_ROOTS_AHEAD may be committed yet.
        assert!(!commit_key_root(&bank, &vote_account, 0, [9; 24]));
        assert!(!commit_key_root(&bank, &vote_account, ax::KEY_ROOTS_AHEAD + 1, [9; 24]));

        // In period 2 (slot 40), roots up to period 6 are accepted, in any
        // order and once each; roots of periods that are over are dropped.
        let bank = Bank::new_from_parent(bank, SlotLeader::default(), 40);
        assert!(commit_key_root(&bank, &vote_account, 6, [6; 24]));
        assert!(commit_key_root(&bank, &vote_account, 5, [5; 24]));
        assert!(!commit_key_root(&bank, &vote_account, 5, [7; 24]));
        assert!(!commit_key_root(&bank, &vote_account, 7, [7; 24]));
        assert_eq!(committed_key_root(&bank, &vote_account, 5), Some([5; 24]));
        assert_eq!(committed_key_root(&bank, &vote_account, 6), Some([6; 24]));
        assert_eq!(committed_key_root(&bank, &vote_account, 0), None);
        // The period before the current one stays: an equivocation in it
        // can still be reported.
        assert!(committed_key_root(&bank, &vote_account, 1).is_some());
        assert!(committed_key_root(&bank, &vote_account, 2).is_some());
        // Another validator's roots are separate, and unknown accounts are ignored.
        assert!(committed_key_root(&bank, &keypairs[1].vote_keypair.pubkey(), 5).is_none());

        assert!(!commit_key_root(&bank, &Pubkey::new_unique(), 5, [1; 24]));

        let mut user_agent = b"agave/4.4.2".to_vec();
        assert_eq!(root_from_user_agent(&user_agent), None);
        append_root_to_user_agent(&mut user_agent, 5, &[3; 24]);
        assert_eq!(root_from_user_agent(&user_agent), Some((5, [3; 24])));
    }
}
