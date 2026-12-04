#![cfg(feature = "agave-unstable-api")]
//! PoC: the post-quantum witness program.
//!
//! Its instruction data carries the Falcon public keys and signatures of a
//! transaction's signers. They are checked wherever transaction signatures
//! are verified (see `agave-pq-auth`), so execution has nothing left to do.
use solana_program_runtime::declare_process_instruction;
pub use agave_pq_auth::witness_program::{ID, check_id, id};

pub const DEFAULT_COMPUTE_UNITS: u64 = 150;

declare_process_instruction!(Entrypoint, DEFAULT_COMPUTE_UNITS, |_invoke_context| {
    Ok(())
});
