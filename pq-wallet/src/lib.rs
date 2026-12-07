//! PoC wallet library for the post-quantum fork: building transactions with
//! Falcon-512 signers, and the transactions that register a validator that
//! was not in genesis. The `pq-wallet` binary and the cluster tests use it.
#![allow(clippy::arithmetic_side_effects)]

pub use agave_pq_auth::signer::FalconKeypair;
use {
    agave_pq_auth::{
        encode_unsigned_witness, entry_signature_range, signature_slot, witness_program,
        WITNESS_HEADER_LEN,
    },
    rand_core::OsRng,
    solana_hash::Hash,
    solana_instruction::Instruction,
    solana_message::{
        v1::{Message, TransactionConfig},
        VersionedMessage,
    },
    solana_pubkey::Pubkey,
    solana_transaction::versioned::VersionedTransaction,
};

/// Largest transaction the chain takes, in bytes. A Falcon-512 signer costs
/// 1,563 of them (public key 897, signature 666), so a transaction has room
/// for two signers at most.
pub const MAX_TRANSACTION_BYTES: usize = 4096;

/// Account data a transaction may load unless it says otherwise.
pub const DEFAULT_LOADED_BYTES: u32 = 256 * 1024;

/// The Falcon key pair behind a node, vote or stake key file of this fork.
pub fn falcon_signer(keypair: &solana_keypair::Keypair) -> Option<FalconKeypair> {
    let falcon = keypair.falcon()?;
    Some(FalconKeypair {
        signing_key: falcon.signing_key_bytes().to_vec(),
        public_key: falcon.public_key().to_vec(),
    })
}

/// Builds and signs a v1 transaction. `signers[0]` pays the fee; every
/// account an instruction marks as signer must be among `signers`.
/// `instructions` must not include the witness instruction. Returns the
/// wire bytes.
pub fn build_transaction(
    signers: &[&FalconKeypair],
    instructions: &[Instruction],
    recent_blockhash: Hash,
    compute_unit_limit: u32,
) -> Result<Vec<u8>, String> {
    build(signers, instructions, recent_blockhash, compute_unit_limit, DEFAULT_LOADED_BYTES, false)
}

/// As [`build_transaction`], for a transaction that loads more account data
/// than [`DEFAULT_LOADED_BYTES`] (one that calls a program that is not a
/// builtin, such as the stake program).
pub fn build_transaction_with_limits(
    signers: &[&FalconKeypair],
    instructions: &[Instruction],
    recent_blockhash: Hash,
    compute_unit_limit: u32,
    loaded_bytes: u32,
) -> Result<Vec<u8>, String> {
    build(signers, instructions, recent_blockhash, compute_unit_limit, loaded_bytes, false)
}

/// As [`build_transaction`], with one bit of the first signature flipped
/// (for tests of what the chain refuses).
pub fn build_tampered_transaction(
    signers: &[&FalconKeypair],
    instructions: &[Instruction],
    recent_blockhash: Hash,
    compute_unit_limit: u32,
) -> Result<Vec<u8>, String> {
    build(signers, instructions, recent_blockhash, compute_unit_limit, DEFAULT_LOADED_BYTES, true)
}

fn build(
    signers: &[&FalconKeypair],
    instructions: &[Instruction],
    recent_blockhash: Hash,
    compute_unit_limit: u32,
    loaded_bytes: u32,
    tamper: bool,
) -> Result<Vec<u8>, String> {
    let payer = signers.first().ok_or("no signer")?.address();
    let public_keys: Vec<&[u8]> = signers.iter().map(|s| s.public_key.as_slice()).collect();
    let witness = Instruction::new_with_bytes(
        witness_program::ID,
        &encode_unsigned_witness(&public_keys),
        vec![],
    );
    let mut all = vec![witness];
    all.extend_from_slice(instructions);

    // v1 transactions state their limits explicitly; unset means zero.
    let config = TransactionConfig {
        priority_fee: None,
        compute_unit_limit: Some(compute_unit_limit),
        loaded_accounts_data_size_limit: Some(loaded_bytes),
        heap_size: None,
    };
    let mut message = Message::try_compile_with_config(&payer, &all, recent_blockhash, config)
        .map_err(|e| format!("cannot compile message: {e:?}"))?;

    // The witness lists the signers in the order the message does.
    let num_signers = usize::from(message.header.num_required_signatures);
    if num_signers != signers.len() {
        return Err(format!(
            "the instructions need {num_signers} signer(s), {} given",
            signers.len()
        ));
    }
    let ordered: Vec<&FalconKeypair> = message.account_keys[..num_signers]
        .iter()
        .map(|key| {
            signers
                .iter()
                .copied()
                .find(|signer| signer.address() == *key)
                .ok_or_else(|| format!("no key pair given for signer {key}"))
        })
        .collect::<Result<_, _>>()?;
    let program_index = message
        .account_keys
        .iter()
        .position(|key| *key == witness_program::ID)
        .unwrap();
    let ordered_keys: Vec<&[u8]> = ordered.iter().map(|s| s.public_key.as_slice()).collect();
    let witness_index = message
        .instructions
        .iter()
        .position(|ix| usize::from(ix.program_id_index) == program_index)
        .unwrap();
    message.instructions[witness_index].data = encode_unsigned_witness(&ordered_keys);

    let unsigned = message.serialize();
    // Locate the witness data inside the serialized message via the first
    // public key.
    let key_offset = unsigned
        .windows(ordered_keys[0].len())
        .position(|window| window == ordered_keys[0])
        .ok_or("witness not found in message")?;
    let witness_offset = key_offset - WITNESS_HEADER_LEN - 1;

    let mut signatures = Vec::with_capacity(num_signers);
    for (i, signer) in ordered.iter().enumerate() {
        let mut pq_signature = signer
            .sign_message(&mut OsRng, &unsigned, witness_offset, num_signers)
            .ok_or("cannot decode signing key")?;
        if tamper && i == 0 {
            // The signature slot below still commits to the tampered bytes,
            // so only the Falcon check can catch it.
            pq_signature[100] ^= 1;
        }
        message.instructions[witness_index].data[entry_signature_range(i)]
            .copy_from_slice(&pq_signature);
        signatures.push(signature_slot(&pq_signature));
    }

    let transaction = VersionedTransaction {
        signatures,
        message: VersionedMessage::V1(message),
    };
    let wire = wincode::serialize(&transaction).map_err(|e| format!("cannot serialize: {e}"))?;
    if wire.len() > MAX_TRANSACTION_BYTES {
        return Err(format!("transaction of {} bytes is too large", wire.len()));
    }
    Ok(wire)
}

/// The key registry program.
pub fn key_registry_program() -> Pubkey {
    Pubkey::new_from_array(agave_ax_sig::votes::KEY_REGISTRY_PROGRAM_ID)
}

/// Instructions that put a validator on a running chain. Each function is
/// one transaction; the comment says who signs it. The node (identity) pays
/// for everything and must be funded first.
pub mod registration {
    use {
        super::key_registry_program,
        agave_ax_sig::{
            finality::{self, registry},
            votes::{config_address, voter_key_id, KEY_ROOTS_SEED},
        },
        solana_instruction::{AccountMeta, Instruction},
        solana_pubkey::Pubkey,
        solana_stake_interface::{
            instruction as stake_instruction,
            state::{Authorized, Lockup},
        },
        solana_vote_interface::{
            instruction::{self as vote_instruction, CreateVoteAccountConfig},
            state::VoteInitV2,
        },
    };

    /// Compute units to allow for the vote account transaction (the vote
    /// program charges what upstream's proof-of-possession check costs).
    pub const VOTE_ACCOUNT_COMPUTE_UNITS: u32 = 60_000;
    /// Compute units to allow for the stake transaction (the stake program
    /// is not a builtin).
    pub const STAKE_COMPUTE_UNITS: u32 = 200_000;
    /// Account data the stake transaction may load (the stake program
    /// itself is several hundred kilobytes).
    pub const STAKE_LOADED_BYTES: u32 = 8 * 1024 * 1024;

    /// Creates the vote account. The node is its validator identity and
    /// withdrawer, the vote account key is its authorized voter, and the
    /// field upstream uses for a BLS key gets the account's tag.
    /// Signers: node, vote account.
    pub fn create_vote_account(node: &Pubkey, vote: &Pubkey, lamports: u64) -> Vec<Instruction> {
        vote_instruction::create_account_with_config_v2(
            node,
            vote,
            &VoteInitV2 {
                node_pubkey: *node,
                authorized_voter: *vote,
                authorized_voter_bls_pubkey: voter_key_id(&vote.to_bytes()),
                authorized_voter_bls_proof_of_possession: [0; 96],
                authorized_withdrawer: *node,
                inflation_rewards_commission_bps: 0,
                block_revenue_commission_bps: 0,
            },
            node,
            node,
            lamports,
            CreateVoteAccountConfig::default(),
        )
    }

    /// Address of a vote account's key roots account.
    pub fn key_roots_address(vote: &Pubkey) -> Pubkey {
        Pubkey::new_from_array(finality::key_roots_address(&vote.to_bytes()))
    }

    /// Creates the validator's key roots account (a seeded address of the
    /// vote account, owned by the key registry program) and registers it.
    /// `lamports` must make it rent exempt. Signers: node, vote account.
    pub fn create_key_roots_account(node: &Pubkey, vote: &Pubkey, lamports: u64) -> Vec<Instruction> {
        let program = key_registry_program();
        let roots = key_roots_address(vote);
        vec![
            solana_system_interface::instruction::create_account_with_seed(
                node,
                &roots,
                vote,
                KEY_ROOTS_SEED,
                lamports,
                finality::KEY_ROOTS_ACCOUNT_LEN as u64,
                &program,
            ),
            Instruction::new_with_bytes(
                program,
                &registry::encode(&registry::Instruction::RegisterKeys),
                vec![
                    AccountMeta::new_readonly(*node, true),
                    AccountMeta::new(roots, false),
                    AccountMeta::new_readonly(*vote, false),
                ],
            ),
        ]
    }

    /// Commits the root of the validator's key table for a coming key
    /// period. Signer: node.
    pub fn commit_key_root(node: &Pubkey, vote: &Pubkey, period: u64, root: [u8; 24]) -> Instruction {
        Instruction::new_with_bytes(
            key_registry_program(),
            &registry::encode(&registry::Instruction::CommitKeyRoot { period, root }),
            vec![
                AccountMeta::new_readonly(*node, true),
                AccountMeta::new(key_roots_address(vote), false),
                AccountMeta::new_readonly(*vote, false),
                AccountMeta::new_readonly(Pubkey::new_from_array(config_address()), false),
            ],
        )
    }

    /// Creates a stake account with `lamports` and delegates it to the vote
    /// account; the node is staker and withdrawer. Signers: node, stake
    /// account.
    pub fn create_stake(node: &Pubkey, stake: &Pubkey, vote: &Pubkey, lamports: u64) -> Vec<Instruction> {
        stake_instruction::create_account_and_delegate_stake(
            node,
            stake,
            vote,
            &Authorized {
                staker: *node,
                withdrawer: *node,
            },
            &Lockup::default(),
            lamports,
        )
    }
}
