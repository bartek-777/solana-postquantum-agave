#![cfg(feature = "agave-unstable-api")]
//! PoC: the key registry program.
//!
//! It owns the accounts that hold validators' Ax key tables and key roots
//! (see `solana_runtime::ax_keys`), and lets a validator record a key root
//! with an ordinary, Falcon-signed transaction:
//!
//! * **CommitKeyRoot**: record the root of the validator's Ax key table for
//!   a coming key period. A leader does this for itself in the footer of a
//!   block it produces; a validator that rarely leads a block would lose its
//!   keys that way, and can send this instead (white paper v1.2, section
//!   5.2: the root "is committed on chain before epoch e starts").
//!
//! * **ReportNotarization**: put a validator's notarization vote on record.
//!   Anyone may send it. One vote is harmless; a second one for another
//!   block in the same slot proves the validator committed to two blocks,
//!   which the white paper calls "a slashable offense" (section 5.3), and
//!   is recorded as an offense. The stake is taken at the next epoch
//!   boundary (`solana_runtime::ax_keys::apply_slashing`). The two votes
//!   come one per transaction because together they do not fit one.
//!
//! CommitKeyRoot is authorized by the node itself: a node's identity is the address of
//! its Falcon-512 key, so the node signs the transaction like any account
//! holder, and the program checks that the signer is the node named in the
//! vote account. (Before node identities were Falcon key hashes this went
//! through a separate "channel key" registered here, with an instruction to
//! replace it; both are gone.) Instruction encoding and account layouts are
//! in `agave_ax_sig::finality`, so tools need nothing but that crate.
//!
//! * **RegisterKeys**: a validator that was not in genesis creates its key
//!   roots account itself with the system program's "create account with
//!   seed" (the address is a seeded address of its vote account under this
//!   program, so only the holder of the vote account key can), and this
//!   instruction turns the empty account into a key roots account. From
//!   then on it commits roots like every validator; its key tables are
//!   never on chain, they travel in chunks checked against the roots.

use {
    agave_ax_sig::{
        finality::{self, registry, slashing},
        rotation::ROOTS_AHEAD,
    },
    solana_instruction_error::InstructionError,
    solana_program_runtime::declare_process_instruction,
    solana_pubkey::Pubkey,
    solana_vote::vote_state_view::VoteStateView,
    std::sync::Arc,
};

solana_pubkey::declare_id!("AxKeys1111111111111111111111111111111111111");

pub const DEFAULT_COMPUTE_UNITS: u64 = 3_000;

/// The cluster's key period length, read from the key config account at
/// instruction account `index`.
fn key_period_slots(
    instruction_context: &solana_transaction_context::instruction::InstructionContext,
    index: u16,
) -> Result<u32, InstructionError> {
    let config = instruction_context.try_borrow_instruction_account(index)?;
    if config.get_key().to_bytes() != agave_ax_sig::votes::config_address()
        || config.get_owner() != &ID
    {
        return Err(InstructionError::InvalidArgument);
    }
    agave_ax_sig::votes::table_header_slots(config.get_data())
        .ok_or(InstructionError::InvalidAccountData)
}

/// Custom errors of ReportNotarization.
pub const ERROR_BAD_VOTE: u32 = 1;
pub const ERROR_NOTHING_NEW: u32 = 2;
pub const ERROR_LEDGER_FULL: u32 = 3;
pub const ERROR_SLOT_NOT_REPORTABLE: u32 = 4;

declare_process_instruction!(Entrypoint, DEFAULT_COMPUTE_UNITS, |invoke_context| {
    let transaction_context = &invoke_context.transaction_context;
    let instruction_context = transaction_context.get_current_instruction_context()?;
    let data = instruction_context.get_instruction_data().to_vec();
    // Account 0 is always the authority: it must have signed.
    instruction_context.check_number_of_instruction_accounts(2)?;
    if !instruction_context.is_instruction_account_signer(0)? {
        return Err(InstructionError::MissingRequiredSignature);
    }
    let authority = *instruction_context.get_key_of_instruction_account(0)?;
    match registry::decode(&data).ok_or(InstructionError::InvalidInstructionData)? {
        // Accounts: authority (signer; the node of the vote account), key
        // roots account (writable), vote account, key config account.
        registry::Instruction::CommitKeyRoot { period, root } => {
            instruction_context.check_number_of_instruction_accounts(4)?;
            let vote_account = {
                let vote = instruction_context.try_borrow_instruction_account(2)?;
                if vote.get_owner() != &solana_sdk_ids::vote::id() {
                    return Err(InstructionError::InvalidAccountOwner);
                }
                let state = VoteStateView::try_new(Arc::new(vote.get_data().to_vec()))
                    .map_err(|_| InstructionError::InvalidAccountData)?;
                // Only the validator's own node may record its roots.
                if state.node_pubkey() != &authority {
                    return Err(InstructionError::MissingRequiredSignature);
                }
                *vote.get_key()
            };
            let period_slots = key_period_slots(&instruction_context, 3)?;
            let current_period = invoke_context
                .environment_config
                .sysvar_cache()
                .get_clock()?
                .slot
                / u64::from(period_slots);
            let mut roots = instruction_context.try_borrow_instruction_account(1)?;
            let expected =
                Pubkey::new_from_array(finality::key_roots_address(&vote_account.to_bytes()));
            if roots.get_key() != &expected || roots.get_owner() != &ID {
                return Err(InstructionError::InvalidArgument);
            }
            // The same rule as for a root committed in a block footer.
            let updated =
                finality::add_key_root(roots.get_data(), current_period, ROOTS_AHEAD, period, root)
                    .ok_or(InstructionError::InvalidArgument)?;
            roots.set_data_from_slice(&updated)
        }
        // Accounts: authority (signer; the node of the vote account), key
        // roots account (writable), vote account.
        registry::Instruction::RegisterKeys => {
            instruction_context.check_number_of_instruction_accounts(3)?;
            let vote_account = {
                let vote = instruction_context.try_borrow_instruction_account(2)?;
                if vote.get_owner() != &solana_sdk_ids::vote::id() {
                    return Err(InstructionError::InvalidAccountOwner);
                }
                let state = VoteStateView::try_new(Arc::new(vote.get_data().to_vec()))
                    .map_err(|_| InstructionError::InvalidAccountData)?;
                if state.node_pubkey() != &authority {
                    return Err(InstructionError::MissingRequiredSignature);
                }
                *vote.get_key()
            };
            // The account must be exactly the empty one the system program
            // just created at the validator's key roots address.
            let mut roots = instruction_context.try_borrow_instruction_account(1)?;
            let expected =
                Pubkey::new_from_array(finality::key_roots_address(&vote_account.to_bytes()));
            if roots.get_key() != &expected || roots.get_owner() != &ID {
                return Err(InstructionError::InvalidArgument);
            }
            let data = roots.get_data();
            if data.len() != finality::KEY_ROOTS_ACCOUNT_LEN || data.iter().any(|byte| *byte != 0) {
                return Err(InstructionError::AccountAlreadyInitialized);
            }
            roots.set_data_from_slice(&finality::key_roots_data(&[]))
        }
        // Accounts: reporter (signer; anyone), slashing ledger (writable),
        // the vote account of the validator that voted, its key roots
        // account, the key config account.
        registry::Instruction::ReportNotarization { slot, shred_version, block_id, signer } => {
            instruction_context.check_number_of_instruction_accounts(5)?;
            let signer =
                slashing::decode_signer(&signer).ok_or(InstructionError::InvalidInstructionData)?;
            let vote_account = {
                let vote = instruction_context.try_borrow_instruction_account(2)?;
                if vote.get_owner() != &solana_sdk_ids::vote::id() {
                    return Err(InstructionError::InvalidAccountOwner);
                }
                if vote.get_key().to_bytes() != signer.validator {
                    return Err(InstructionError::InvalidArgument);
                }
                *vote.get_key()
            };
            let period_slots = key_period_slots(&instruction_context, 4)?;
            let clock = invoke_context.environment_config.sysvar_cache().get_clock()?;
            // A vote can be reported while the root of its key period is on
            // chain: during that period and the one after it. With the
            // paper's parameters a key period is an epoch of 18,000 slots.
            let key_root = {
                let roots = instruction_context.try_borrow_instruction_account(3)?;
                let expected =
                    Pubkey::new_from_array(finality::key_roots_address(&vote_account.to_bytes()));
                if roots.get_key() != &expected || roots.get_owner() != &ID {
                    return Err(InstructionError::InvalidArgument);
                }
                let period = slot / u64::from(period_slots);
                let current = clock.slot / u64::from(period_slots);
                finality::parse_key_roots(roots.get_data())
                    .into_iter()
                    .find(|(entry_period, _)| *entry_period == period)
                    .filter(|_| slot <= clock.slot && period.saturating_add(1) >= current)
                    .map(|(_, root)| root)
                    .ok_or(InstructionError::Custom(ERROR_SLOT_NOT_REPORTABLE))?
            };
            let mut ledger_account = instruction_context.try_borrow_instruction_account(1)?;
            if ledger_account.get_key().to_bytes() != slashing::ledger_address()
                || ledger_account.get_owner() != &ID
            {
                return Err(InstructionError::InvalidArgument);
            }
            let mut ledger = slashing::Ledger::from_bytes(ledger_account.get_data())
                .ok_or(InstructionError::InvalidAccountData)?;
            slashing::report_notarization(
                &mut ledger,
                slot,
                shred_version,
                &block_id,
                &signer,
                period_slots,
                &key_root,
                clock.epoch,
            )
            .map_err(|err| {
                InstructionError::Custom(match err {
                    slashing::ReportError::BadVote(_) => ERROR_BAD_VOTE,
                    slashing::ReportError::NothingNew => ERROR_NOTHING_NEW,
                    slashing::ReportError::Full => ERROR_LEDGER_FULL,
                })
            })?;
            ledger_account.set_data_from_slice(&ledger.to_bytes())
        }
    }
});
