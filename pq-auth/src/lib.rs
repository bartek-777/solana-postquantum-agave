//! Proof of concept: post-quantum transaction authorization.
//!
//! Follows section 5.7 of the Alpenglow white paper v1.2 ("Securing the Rest
//! of the Stack"): transactions are signed with Falcon-512, and an account
//! address is the SHA-256 hash of the post-quantum public key, so addresses
//! stay 32 bytes.
//!
//! # Wire format
//!
//! The transaction wire format is unchanged (a standard v1 transaction), so
//! packet handling, block storage and RPC keep working. The post-quantum
//! material travels in the data of one instruction addressed to the
//! [`witness_program`], a no-op built-in:
//!
//! ```text
//! witness data := version (1 byte, = 1) | n (1 byte) | n * entry
//! entry        := scheme (1 byte, 1 = Falcon-512)
//!               | public key (897 bytes)
//!               | signature  (666 bytes)
//! ```
//!
//! Entry `i` authorizes signer `i` (static account key `i`). For each signer:
//!
//! * the account key must equal [`derive_address`] of the entry's public key;
//! * the Falcon signature must verify over the serialized message with every
//!   entry's signature bytes zeroed (a signature cannot sign itself);
//! * the 64-byte legacy signature slot must equal [`signature_slot`] of the
//!   Falcon signature, which keeps transaction ids 64 bytes and unique.
//!
//! # Not converted yet
//!
//! Simple vote transactions are still verified with Ed25519. Consensus
//! signatures are a separate milestone (Ax, white paper section 5.2).
//!
//! This is unaudited prototype code.
#![allow(clippy::arithmetic_side_effects)]

use {
    agave_transaction_view::{
        sanitize::SanitizeConfig,
        transaction_data::TransactionData,
        transaction_version::TransactionVersion,
        transaction_view::{SanitizedTransactionView, TransactionView},
    },
    fn_dsa_comm::{DomainContext, HASH_ID_RAW},
    fn_dsa_vrfy::{VerifyingKey, VerifyingKeyStandard},
    sha2::{Digest, Sha256},
    solana_pubkey::Pubkey,
    solana_signature::Signature,
    std::ops::Range,
};

/// The no-op built-in program whose instruction data carries the witness.
pub mod channel;

pub mod witness_program {
    solana_pubkey::declare_id!("PqWitness1111111111111111111111111111111111");
}

pub const WITNESS_VERSION: u8 = 1;
pub const SCHEME_FALCON_512: u8 = 1;
pub const FALCON_512_LOGN: u32 = 9;
pub const FALCON_512_PUBLIC_KEY_LEN: usize = fn_dsa_comm::vrfy_key_size(FALCON_512_LOGN);
pub const FALCON_512_SIGNATURE_LEN: usize = fn_dsa_comm::signature_size(FALCON_512_LOGN);
pub const FALCON_512_SIGNING_KEY_LEN: usize = fn_dsa_comm::sign_key_size(FALCON_512_LOGN);
// The sizes the white paper quotes for Falcon-512.
const _: () = assert!(FALCON_512_PUBLIC_KEY_LEN == 897 && FALCON_512_SIGNATURE_LEN == 666);

pub const WITNESS_HEADER_LEN: usize = 2;
pub const WITNESS_ENTRY_LEN: usize = 1 + FALCON_512_PUBLIC_KEY_LEN + FALCON_512_SIGNATURE_LEN;

/// FN-DSA domain separation context for transaction signatures.
pub const TRANSACTION_DOMAIN: DomainContext<'static> = DomainContext(b"solana-pq-transaction-v1");
const ADDRESS_TAG: &[u8] = b"solana-pq-address-v1";
const SLOT_TAG_LO: &[u8] = b"solana-pq-sigslot-v1/0";
const SLOT_TAG_HI: &[u8] = b"solana-pq-sigslot-v1/1";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PqAuthError {
    /// No instruction to the witness program.
    MissingWitness,
    /// More than one instruction to the witness program.
    MultipleWitnesses,
    MalformedWitness,
    /// The witness does not have exactly one entry per required signature.
    SignerCountMismatch,
    UnsupportedScheme,
    /// The account key is not the hash of the supplied public key.
    AddressMismatch,
    /// The 64-byte signature slot does not commit to the Falcon signature.
    SlotMismatch,
    BadPublicKey,
    BadSignature,
}

/// Account address for a post-quantum public key: SHA-256(tag | scheme | key).
pub fn derive_address(scheme: u8, public_key: &[u8]) -> Pubkey {
    let mut hasher = Sha256::new();
    hasher.update(ADDRESS_TAG);
    hasher.update([scheme]);
    hasher.update(public_key);
    Pubkey::new_from_array(hasher.finalize().into())
}

/// Checks a Falcon-512 signature over `message` made under the domain
/// separation string `domain`, with the key `public_key` (897 bytes).
///
/// Node identities are addresses of such keys ([`derive_address`]); the
/// caller checks that `public_key` hashes to the identity it expects.
pub fn verify_falcon(public_key: &[u8], domain: &[u8], message: &[u8], signature: &[u8]) -> bool {
    if signature.len() != FALCON_512_SIGNATURE_LEN {
        return false;
    }
    let Some(verifying_key) = VerifyingKeyStandard::decode(public_key) else {
        return false;
    };
    verifying_key.verify(signature, &DomainContext(domain), &HASH_ID_RAW, message)
}

/// The value that must occupy the legacy 64-byte signature slot.
pub fn signature_slot(pq_signature: &[u8]) -> Signature {
    let mut out = [0u8; 64];
    for (tag, half) in [SLOT_TAG_LO, SLOT_TAG_HI].into_iter().zip(out.chunks_mut(32)) {
        let mut hasher = Sha256::new();
        hasher.update(tag);
        hasher.update(pq_signature);
        half.copy_from_slice(&hasher.finalize());
    }
    Signature::from(out)
}

pub const fn witness_len(num_signers: usize) -> usize {
    WITNESS_HEADER_LEN + num_signers * WITNESS_ENTRY_LEN
}

/// Byte range of entry `i`'s public key inside the witness data.
pub const fn entry_public_key_range(i: usize) -> Range<usize> {
    let start = WITNESS_HEADER_LEN + i * WITNESS_ENTRY_LEN + 1;
    start..start + FALCON_512_PUBLIC_KEY_LEN
}

/// Byte range of entry `i`'s signature inside the witness data.
pub const fn entry_signature_range(i: usize) -> Range<usize> {
    let start = WITNESS_HEADER_LEN + i * WITNESS_ENTRY_LEN + 1 + FALCON_512_PUBLIC_KEY_LEN;
    start..start + FALCON_512_SIGNATURE_LEN
}

/// Witness data with the given Falcon-512 public keys and zeroed signatures.
pub fn encode_unsigned_witness(public_keys: &[&[u8]]) -> Vec<u8> {
    let mut data = vec![0u8; witness_len(public_keys.len())];
    data[0] = WITNESS_VERSION;
    data[1] = public_keys.len() as u8;
    for (i, public_key) in public_keys.iter().enumerate() {
        assert_eq!(public_key.len(), FALCON_512_PUBLIC_KEY_LEN);
        data[WITNESS_HEADER_LEN + i * WITNESS_ENTRY_LEN] = SCHEME_FALCON_512;
        data[entry_public_key_range(i)].copy_from_slice(public_key);
    }
    data
}

/// The bytes that are actually signed: the message with all witness
/// signature fields zeroed.
pub fn signing_payload(message: &[u8], witness_offset: usize, num_signers: usize) -> Vec<u8> {
    let mut payload = message.to_vec();
    for i in 0..num_signers {
        let range = entry_signature_range(i);
        payload[witness_offset + range.start..witness_offset + range.end].fill(0);
    }
    payload
}

/// Verifies every signer of a message. `witness` is the byte range of the
/// witness instruction data inside `message`.
pub fn verify_message(
    signatures: &[Signature],
    signer_keys: &[Pubkey],
    message: &[u8],
    witness: Range<usize>,
) -> Result<(), PqAuthError> {
    let data = message
        .get(witness.clone())
        .ok_or(PqAuthError::MalformedWitness)?;
    if data.len() < WITNESS_HEADER_LEN || data[0] != WITNESS_VERSION {
        return Err(PqAuthError::MalformedWitness);
    }
    let num_signers = usize::from(data[1]);
    if num_signers == 0 || num_signers != signatures.len() || num_signers > signer_keys.len() {
        return Err(PqAuthError::SignerCountMismatch);
    }
    if data.len() != witness_len(num_signers) {
        return Err(PqAuthError::MalformedWitness);
    }

    let payload = signing_payload(message, witness.start, num_signers);
    for i in 0..num_signers {
        if data[WITNESS_HEADER_LEN + i * WITNESS_ENTRY_LEN] != SCHEME_FALCON_512 {
            return Err(PqAuthError::UnsupportedScheme);
        }
        let public_key = &data[entry_public_key_range(i)];
        let pq_signature = &data[entry_signature_range(i)];
        if derive_address(SCHEME_FALCON_512, public_key) != signer_keys[i] {
            return Err(PqAuthError::AddressMismatch);
        }
        if signature_slot(pq_signature) != signatures[i] {
            return Err(PqAuthError::SlotMismatch);
        }
        let verifying_key =
            VerifyingKeyStandard::decode(public_key).ok_or(PqAuthError::BadPublicKey)?;
        if !verifying_key.verify(pq_signature, &TRANSACTION_DOMAIN, &HASH_ID_RAW, &payload) {
            return Err(PqAuthError::BadSignature);
        }
    }
    Ok(())
}

/// True only in test-harness builds; see the `legacy-ed25519-for-tests` feature.
pub const LEGACY_ED25519_ALLOWED: bool = cfg!(feature = "legacy-ed25519-for-tests");

/// Same rule the packet pipeline uses to recognise a simple vote transaction.
pub fn is_simple_vote_view<const SANITIZED: bool, D: TransactionData>(
    view: &TransactionView<SANITIZED, D>,
) -> bool {
    if view.num_signatures() > 2
        || !matches!(view.version(), TransactionVersion::Legacy)
        || view.num_instructions() != 1
    {
        return false;
    }
    let Some(instruction) = view.instructions_iter().next() else {
        return false;
    };
    view.static_account_keys()
        .get(usize::from(instruction.program_id_index))
        .is_some_and(|program_id| *program_id == solana_sdk_ids::vote::id())
}

/// Post-quantum verification of a transaction view.
pub fn verify_view<const SANITIZED: bool, D: TransactionData>(
    view: &TransactionView<SANITIZED, D>,
) -> Result<(), PqAuthError> {
    let message = view.message_data();
    let keys = view.static_account_keys();
    let message_start = message.as_ptr() as usize;

    let mut witness: Option<Range<usize>> = None;
    for instruction in view.instructions_iter() {
        let is_witness = keys
            .get(usize::from(instruction.program_id_index))
            .is_some_and(|program_id| *program_id == witness_program::ID);
        if !is_witness {
            continue;
        }
        if witness.is_some() {
            return Err(PqAuthError::MultipleWitnesses);
        }
        // Instruction data is a sub-slice of the message bytes.
        let start = (instruction.data.as_ptr() as usize)
            .checked_sub(message_start)
            .ok_or(PqAuthError::MalformedWitness)?;
        let end = start
            .checked_add(instruction.data.len())
            .filter(|end| *end <= message.len())
            .ok_or(PqAuthError::MalformedWitness)?;
        witness = Some(start..end);
    }
    let witness = witness.ok_or(PqAuthError::MissingWitness)?;
    verify_message(view.signatures(), keys, message, witness)
}

/// The fork's transaction signature rule, used by packet ingest, block replay
/// and RPC: Falcon-512 for every transaction.
///
/// Upstream's TowerBFT votes are transactions signed with Ed25519. They get
/// no exemption here: a transaction is "simple vote" by its shape alone (one
/// instruction to the vote program, whichever instruction it is), so an
/// exemption would let an Ed25519 signature authorize a withdrawal from a
/// vote account or a change of its authorities, with the account address
/// read as the Ed25519 public key. Alpenglow votes are not transactions and
/// are signed with Ax.
pub fn verify_transaction_view<const SANITIZED: bool, D: TransactionData>(
    view: &TransactionView<SANITIZED, D>,
) -> bool {
    let legacy = LEGACY_ED25519_ALLOWED
        && (is_simple_vote_view(view) || verify_view(view) == Err(PqAuthError::MissingWitness));
    if legacy {
        // Test harness builds only (see `LEGACY_ED25519_ALLOWED`).
        let message = view.message_data();
        let signatures = view.signatures();
        return !signatures.is_empty()
            && signatures
                .iter()
                .zip(view.static_account_keys())
                .all(|(signature, key)| signature.verify(key.as_ref(), message));
    }
    verify_view(view).is_ok()
}

/// Verifies a serialized transaction.
pub fn verify_wire_transaction(data: &[u8], config: &SanitizeConfig) -> bool {
    SanitizedTransactionView::try_new_sanitized(data, config)
        .is_ok_and(|view| verify_transaction_view(&view))
}

#[cfg(feature = "sign")]
pub mod signer {
    //! Key generation and signing for clients.
    use {
        super::*,
        fn_dsa_comm::{CryptoRng, RngCore},
        fn_dsa_kgen::{KeyPairGenerator, KeyPairGeneratorStandard},
        fn_dsa_sign::{SigningKey, SigningKeyStandard},
    };

    pub struct FalconKeypair {
        pub signing_key: Vec<u8>,
        pub public_key: Vec<u8>,
    }

    impl FalconKeypair {
        pub fn generate<R: CryptoRng + RngCore>(rng: &mut R) -> Self {
            let mut signing_key = vec![0u8; FALCON_512_SIGNING_KEY_LEN];
            let mut public_key = vec![0u8; FALCON_512_PUBLIC_KEY_LEN];
            KeyPairGeneratorStandard::default().keygen(
                FALCON_512_LOGN,
                rng,
                &mut signing_key,
                &mut public_key,
            );
            Self {
                signing_key,
                public_key,
            }
        }

        pub fn address(&self) -> Pubkey {
            derive_address(SCHEME_FALCON_512, &self.public_key)
        }

        /// Signs `message`, whose witness instruction data starts at
        /// `witness_offset` and has `num_signers` entries.
        pub fn sign_message<R: CryptoRng + RngCore>(
            &self,
            rng: &mut R,
            message: &[u8],
            witness_offset: usize,
            num_signers: usize,
        ) -> Option<Vec<u8>> {
            let mut signing_key = SigningKeyStandard::decode(&self.signing_key)?;
            let payload = signing_payload(message, witness_offset, num_signers);
            let mut signature = vec![0u8; FALCON_512_SIGNATURE_LEN];
            signing_key.sign(rng, &TRANSACTION_DOMAIN, &HASH_ID_RAW, &payload, &mut signature);
            Some(signature)
        }
    }
}
