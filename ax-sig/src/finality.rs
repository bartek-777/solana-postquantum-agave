//! External finalization proofs.
//!
//! Alpenglow white paper v1.2, section 5.7: with no aggregate signatures, a
//! third party is shown that a block is final by "sharing the necessary 80%
//! notarization or 60% notarization and 60% finalization votes with them".
//! Validators cache each other's one-time keys, but only the root of each
//! key table is on chain, so "an external finalization proof needs to be
//! accompanied with the OTS public key and the Merkle path to the on-chain
//! root for each signature".
//!
//! This module has
//!
//! * the proof ([`FinalizationProof`]) and its verification ([`verify`]),
//!   which needs nothing but the proof, each signer's stake and each
//!   signer's on-chain key root;
//! * a [`Collector`] that a node feeds with the votes it has verified and
//!   that assembles the proof for the newest finalized block;
//! * the layout of the on-chain key roots account.
//!
//! All three ways the paper lists are supported: 80% notarization votes;
//! 60% notarization and 60% finalization votes; and the "somewhat more
//! compact" 20% notarization approvals and 60% finalization votes.

use {
    crate::{
        verify as verify_signature, verify_path, verify_zero_bit,
        votes::{tweak, VoteKind},
        Hash24, Signature, HASH_LEN, KEYS_PER_SLOT,
    },
    sha2::{Digest, Sha256},
    std::{
        collections::{BTreeMap, HashMap},
        sync::{Arc, LazyLock, Mutex},
    },
};

/// Stake share, in percent, of notarization votes that finalizes a block on
/// its own (fast finalization).
pub const FAST_FINALIZATION_PERCENT: u64 = 80;
/// Stake share, in percent, needed of both notarization and finalization
/// votes otherwise.
pub const SLOW_FINALIZATION_PERCENT: u64 = 60;

/// Stake share, in percent, of notarization approvals that stands in for the
/// notarization votes in the compact form.
pub const APPROVAL_PERCENT: u64 = 20;

const PROOF_MAGIC: [u8; 8] = *b"AXFINAL2";

/// The bytes a validator signs in a notarization vote for a block: the
/// consensus crate's `VotePayloadToSign::Notar` encoding (a test there
/// checks the two agree).
pub fn notarize_message(slot: u64, block_id: &[u8; 32], shred_version: u16) -> Vec<u8> {
    let mut message = Vec::with_capacity(43);
    message.push(1);
    message.extend_from_slice(&slot.to_le_bytes());
    message.extend_from_slice(block_id);
    message.extend_from_slice(&shred_version.to_le_bytes());
    message
}

/// The bytes a validator signs in a notarization approval for a block: the
/// consensus crate's `Approval::Notarize(block).payload_to_sign` (a test
/// there checks the two agree).
pub fn notarize_approval_message(slot: u64, block_id: &[u8; 32], shred_version: u16) -> Vec<u8> {
    let mut message = b"alpenglow-approval-v1".to_vec();
    message.extend_from_slice(&0u32.to_le_bytes());
    message.extend_from_slice(&slot.to_le_bytes());
    message.extend_from_slice(block_id);
    message.extend_from_slice(&shred_version.to_le_bytes());
    message
}

/// One validator's vote as an outside verifier needs it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignerProof {
    /// The validator's vote account.
    pub validator: [u8; 32],
    /// What travelled with the vote: key index and one-time signature.
    pub proof: Vec<u8>,
    /// The one-time public value the signature verifies against.
    pub key: Hash24,
    /// Merkle path from `key` to the validator's on-chain key root.
    pub path: Vec<Hash24>,
}

/// Proof that the block `block_id` in `slot` is final.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FinalizationProof {
    pub slot: u64,
    pub block_id: [u8; 32],
    /// Cluster identifier that is part of what validators sign.
    pub shred_version: u16,
    /// Notarization votes for the block.
    pub notarize: Vec<SignerProof>,
    /// Notarization approvals for the block (compact form only).
    pub approvals: Vec<SignerProof>,
    /// Finalization votes for the slot; empty for fast finalization.
    pub finalize: Vec<SignerProof>,
}

impl FinalizationProof {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = PROOF_MAGIC.to_vec();
        out.extend_from_slice(&self.slot.to_le_bytes());
        out.extend_from_slice(&self.block_id);
        out.extend_from_slice(&self.shred_version.to_le_bytes());
        for signers in [&self.notarize, &self.approvals, &self.finalize] {
            out.extend_from_slice(&(signers.len() as u32).to_le_bytes());
            for signer in signers {
                out.extend_from_slice(&signer.validator);
                out.extend_from_slice(&(signer.proof.len() as u16).to_le_bytes());
                out.extend_from_slice(&signer.proof);
                out.extend_from_slice(&signer.key);
                out.push(signer.path.len() as u8);
                for node in &signer.path {
                    out.extend_from_slice(node);
                }
            }
        }
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        fn take<'a>(rest: &mut &'a [u8], len: usize) -> Option<&'a [u8]> {
            let (head, tail) = rest.split_at_checked(len)?;
            *rest = tail;
            Some(head)
        }
        let mut rest = bytes;
        if take(&mut rest, 8)? != PROOF_MAGIC {
            return None;
        }
        let slot = u64::from_le_bytes(take(&mut rest, 8)?.try_into().ok()?);
        let block_id = take(&mut rest, 32)?.try_into().ok()?;
        let shred_version = u16::from_le_bytes(take(&mut rest, 2)?.try_into().ok()?);
        let mut lists = Vec::with_capacity(3);
        for _ in 0..3 {
            let count = u32::from_le_bytes(take(&mut rest, 4)?.try_into().ok()?) as usize;
            let mut signers = Vec::new();
            for _ in 0..count {
                let validator = take(&mut rest, 32)?.try_into().ok()?;
                let proof_len = u16::from_le_bytes(take(&mut rest, 2)?.try_into().ok()?) as usize;
                let proof = take(&mut rest, proof_len)?.to_vec();
                let key = take(&mut rest, HASH_LEN)?.try_into().ok()?;
                let path_len = usize::from(take(&mut rest, 1)?[0]);
                let path = take(&mut rest, path_len * HASH_LEN)?
                    .chunks_exact(HASH_LEN)
                    .map(|node| node.try_into().unwrap())
                    .collect();
                signers.push(SignerProof {
                    validator,
                    proof,
                    key,
                    path,
                });
            }
            lists.push(signers);
        }
        let finalize = lists.pop()?;
        let approvals = lists.pop()?;
        let notarize = lists.pop()?;
        rest.is_empty().then_some(Self {
            slot,
            block_id,
            shred_version,
            notarize,
            approvals,
            finalize,
        })
    }
}

/// How a proof shows finality, with the stake behind it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Finality {
    /// Notarization votes from at least 80% of stake.
    Fast { notarize_stake: u64 },
    /// Notarization and finalization votes from at least 60% of stake each.
    Slow {
        notarize_stake: u64,
        finalize_stake: u64,
    },
    /// Notarization approvals from at least 20% of stake and finalization
    /// votes from at least 60%.
    Compact {
        approval_stake: u64,
        finalize_stake: u64,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProofError {
    /// A validator appears twice in one list.
    DuplicateSigner([u8; 32]),
    /// A signer has no stake or no key root on chain for the slot's period.
    UnknownSigner([u8; 32]),
    /// A one-time signature does not verify against the key given with it.
    BadSignature([u8; 32]),
    /// A key's Merkle path does not lead to the signer's on-chain root.
    BadKeyPath([u8; 32]),
    /// Every vote checks out, but they are not enough.
    NotEnoughStake {
        notarize_stake: u64,
        approval_stake: u64,
        finalize_stake: u64,
        total_stake: u64,
    },
}

fn check_signer(
    kind: VoteKind,
    slot: u64,
    period_slots: u32,
    message: &[u8],
    signer: &SignerProof,
    root: &Hash24,
) -> Result<(), ProofError> {
    let period = slot / u64::from(period_slots);
    let slot_index = (slot % u64::from(period_slots)) as u32;
    let bad_signature = ProofError::BadSignature(signer.validator);
    let Some((&key_index, signature)) = signer.proof.split_first() else {
        return Err(bad_signature);
    };
    if !kind.key_indices().contains(&key_index) || signer.proof.len() != kind.proof_len() {
        return Err(bad_signature);
    }
    let tweak = tweak(&signer.validator, period, slot_index, key_index);
    let valid = if kind.is_zero_bit() {
        let revealed: Hash24 = signature.try_into().unwrap();
        verify_zero_bit(&signer.key, &tweak, &revealed)
    } else {
        let signature: &Signature = signature.try_into().unwrap();
        verify_signature(&signer.key, &tweak, message, signature)
    };
    if !valid {
        return Err(bad_signature);
    }
    let slot_levels = KEYS_PER_SLOT.next_power_of_two().trailing_zeros() as usize;
    let table_levels = period_slots.next_power_of_two().trailing_zeros() as usize;
    if signer.path.len() != slot_levels + table_levels
        || !verify_path(
            root,
            slot_index as usize,
            usize::from(key_index),
            &signer.key,
            &signer.path,
        )
    {
        return Err(ProofError::BadKeyPath(signer.validator));
    }
    Ok(())
}

/// Checks a finalization proof.
///
/// `period_slots` is the cluster's key period length and `total_stake` the
/// stake of all validators. `validator` returns, for a vote account, its
/// stake and the key root it committed on chain for the period the proof's
/// slot is in. Those inputs must come from state the verifier already
/// trusts; this function does not establish them.
pub fn verify(
    proof: &FinalizationProof,
    period_slots: u32,
    total_stake: u64,
    validator: impl Fn(&[u8; 32]) -> Option<(u64, Hash24)>,
) -> Result<Finality, ProofError> {
    let notarize = notarize_message(proof.slot, &proof.block_id, proof.shred_version);
    let approval = notarize_approval_message(proof.slot, &proof.block_id, proof.shred_version);
    let mut stakes = [0u64; 3];
    for (stake_sum, (kind, signers, message)) in stakes.iter_mut().zip([
        (VoteKind::Notarize, &proof.notarize, &notarize),
        (VoteKind::NotarizeApproval, &proof.approvals, &approval),
        (VoteKind::Finalize, &proof.finalize, &notarize),
    ]) {
        let mut seen = HashMap::new();
        for signer in signers {
            if seen.insert(signer.validator, ()).is_some() {
                return Err(ProofError::DuplicateSigner(signer.validator));
            }
            let (stake, root) =
                validator(&signer.validator).ok_or(ProofError::UnknownSigner(signer.validator))?;
            check_signer(kind, proof.slot, period_slots, message, signer, &root)?;
            *stake_sum += stake;
        }
    }
    let [notarize_stake, approval_stake, finalize_stake] = stakes;
    let reaches = |stake: u64, percent: u64| {
        total_stake > 0 && u128::from(stake) * 100 >= u128::from(total_stake) * u128::from(percent)
    };
    if reaches(notarize_stake, FAST_FINALIZATION_PERCENT) {
        Ok(Finality::Fast { notarize_stake })
    } else if reaches(finalize_stake, SLOW_FINALIZATION_PERCENT)
        && reaches(notarize_stake, SLOW_FINALIZATION_PERCENT)
    {
        Ok(Finality::Slow {
            notarize_stake,
            finalize_stake,
        })
    } else if reaches(finalize_stake, SLOW_FINALIZATION_PERCENT)
        && reaches(approval_stake, APPROVAL_PERCENT)
    {
        Ok(Finality::Compact {
            approval_stake,
            finalize_stake,
        })
    } else {
        Err(ProofError::NotEnoughStake {
            notarize_stake,
            approval_stake,
            finalize_stake,
            total_stake,
        })
    }
}

// ---------------------------------------------------------------------------
// Equivocation proofs.

const EQUIVOCATION_MAGIC: [u8; 8] = *b"AXEQUIV1";

/// Proof that a validator signed notarization votes for two different
/// blocks of one slot. For a slot's leader these are two conflicting block
/// commitments (white paper v1.2, definition 53: "it has evidence of leader
/// equivocation ... In this case, slashing is also possible"). Both votes
/// use the same one-time key, so the proof is also a reuse of that key.
///
/// Anyone can check it with the validator's on-chain key root; see
/// [`verify_equivocation`]. What follows from a valid proof (slashing) is
/// not defined here.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EquivocationProof {
    pub slot: u64,
    pub shred_version: u16,
    /// The two blocks, each with the validator's vote for it. Both votes
    /// name the same validator.
    pub first: ([u8; 32], SignerProof),
    pub second: ([u8; 32], SignerProof),
}

impl EquivocationProof {
    /// The validator (vote account) that equivocated.
    pub fn validator(&self) -> [u8; 32] {
        self.first.1.validator
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        // Reuses the finalization proof encoding for the two votes.
        let as_proof = |(block_id, signer): &([u8; 32], SignerProof)| FinalizationProof {
            slot: self.slot,
            block_id: *block_id,
            shred_version: self.shred_version,
            notarize: vec![signer.clone()],
            approvals: Vec::new(),
            finalize: Vec::new(),
        };
        let (first, second) = (as_proof(&self.first).to_bytes(), as_proof(&self.second).to_bytes());
        let mut out = EQUIVOCATION_MAGIC.to_vec();
        out.extend_from_slice(&(first.len() as u32).to_le_bytes());
        out.extend_from_slice(&first);
        out.extend_from_slice(&second);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let rest = bytes.strip_prefix(&EQUIVOCATION_MAGIC)?;
        let (len, rest) = rest.split_at_checked(4)?;
        let (first, second) = rest.split_at_checked(u32::from_le_bytes(len.try_into().ok()?) as usize)?;
        let (first, second) = (
            FinalizationProof::from_bytes(first)?,
            FinalizationProof::from_bytes(second)?,
        );
        let single = |proof: &FinalizationProof| {
            (proof.finalize.is_empty() && proof.approvals.is_empty() && proof.notarize.len() == 1)
                .then(|| (proof.block_id, proof.notarize[0].clone()))
        };
        (first.slot == second.slot && first.shred_version == second.shred_version).then_some(())?;
        Some(Self {
            slot: first.slot,
            shred_version: first.shred_version,
            first: single(&first)?,
            second: single(&second)?,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EquivocationError {
    /// The two votes are for the same block, or name different validators.
    NotAConflict,
    /// One of the votes does not verify; the inner error says why.
    BadVote(ProofError),
}

/// Checks an equivocation proof against `key_root`, the key root the
/// validator [`EquivocationProof::validator`] committed on chain for the
/// period the slot is in. `period_slots` is the cluster's key period length.
pub fn verify_equivocation(
    proof: &EquivocationProof,
    period_slots: u32,
    key_root: &Hash24,
) -> Result<(), EquivocationError> {
    if proof.first.0 == proof.second.0 || proof.first.1.validator != proof.second.1.validator {
        return Err(EquivocationError::NotAConflict);
    }
    for (block_id, signer) in [&proof.first, &proof.second] {
        check_signer(
            VoteKind::Notarize,
            proof.slot,
            period_slots,
            &notarize_message(proof.slot, block_id, proof.shred_version),
            signer,
            key_root,
        )
        .map_err(EquivocationError::BadVote)?;
    }
    Ok(())
}

/// Equivocation proofs a node has collected, newest last.
#[derive(Default)]
pub struct EvidenceStore {
    proofs: Vec<Arc<EquivocationProof>>,
}

impl EvidenceStore {
    /// Most proofs kept; older ones are dropped.
    pub const CAPACITY: usize = 64;

    /// Adds a proof unless one for the same validator and slot is held.
    pub fn add(&mut self, proof: EquivocationProof) {
        if self
            .proofs
            .iter()
            .any(|held| held.slot == proof.slot && held.validator() == proof.validator())
        {
            return;
        }
        if self.proofs.len() == Self::CAPACITY {
            self.proofs.remove(0);
        }
        self.proofs.push(Arc::new(proof));
    }

    pub fn proofs(&self) -> Vec<Arc<EquivocationProof>> {
        self.proofs.clone()
    }
}

/// The equivocation evidence of the node with identity `node`. Same PoC
/// shortcut as [`collector_for`].
pub fn evidence_for(node: &[u8; 32]) -> Arc<Mutex<EvidenceStore>> {
    static STORES: LazyLock<Mutex<HashMap<[u8; 32], Arc<Mutex<EvidenceStore>>>>> =
        LazyLock::new(Default::default);
    STORES.lock().unwrap().entry(*node).or_default().clone()
}

// ---------------------------------------------------------------------------
// The on-chain key roots account.

/// Number of (period, root) entries a validator's roots account holds.
pub const KEY_ROOT_ENTRIES: usize = 8;
pub const KEY_ROOTS_MAGIC: [u8; 8] = *b"AXROOTS2";
pub const KEY_ROOT_ENTRY_LEN: usize = 8 + HASH_LEN;
pub const KEY_ROOTS_ACCOUNT_LEN: usize = 8 + KEY_ROOT_ENTRIES * KEY_ROOT_ENTRY_LEN;

/// Address of the account that records the key roots of `vote_account`.
pub fn key_roots_address(vote_account: &[u8; 32]) -> [u8; 32] {
    crate::votes::seeded_address(vote_account, crate::votes::KEY_ROOTS_SEED)
}

/// The (period, root) entries in a key roots account's data. An entry with
/// an all-zero root is empty.
pub fn parse_key_roots(data: &[u8]) -> Vec<(u64, Hash24)> {
    if data.len() != KEY_ROOTS_ACCOUNT_LEN || data[..8] != KEY_ROOTS_MAGIC {
        return Vec::new();
    }
    data[8..]
        .chunks_exact(KEY_ROOT_ENTRY_LEN)
        .map(|entry| {
            (
                u64::from_le_bytes(entry[..8].try_into().unwrap()),
                Hash24::try_from(&entry[8..]).unwrap(),
            )
        })
        .filter(|(_, root)| *root != [0u8; HASH_LEN])
        .collect()
}

/// Account data holding `entries` (at most [`KEY_ROOT_ENTRIES`]).
pub fn key_roots_data(entries: &[(u64, Hash24)]) -> Vec<u8> {
    let mut data = vec![0u8; KEY_ROOTS_ACCOUNT_LEN];
    data[..8].copy_from_slice(&KEY_ROOTS_MAGIC);
    for (i, (period, root)) in entries.iter().take(KEY_ROOT_ENTRIES).enumerate() {
        let start = 8 + i * KEY_ROOT_ENTRY_LEN;
        data[start..start + 8].copy_from_slice(&period.to_le_bytes());
        data[start + 8..start + KEY_ROOT_ENTRY_LEN].copy_from_slice(root);
    }
    data
}

/// The data of a key roots account after `root` is recorded for `period`,
/// or `None` if that is not allowed: a root may be recorded only for one of
/// the `periods_ahead` periods after `current_period`, and only once per
/// period. Roots of periods that are over are dropped, except the one just
/// before the current period; the current period's is kept. The rule is
/// the same whether the root arrives in a block footer or in a transaction.
pub fn add_key_root(
    data: &[u8],
    current_period: u64,
    periods_ahead: u64,
    period: u64,
    root: Hash24,
) -> Option<Vec<u8>> {
    if data.len() != KEY_ROOTS_ACCOUNT_LEN
        || data[..8] != KEY_ROOTS_MAGIC
        || period <= current_period
        || period > current_period.saturating_add(periods_ahead)
        || root == [0u8; HASH_LEN]
    {
        return None;
    }
    let recorded = parse_key_roots(data);
    if recorded.iter().any(|(entry_period, _)| *entry_period == period) {
        return None;
    }
    let mut entries: Vec<(u64, Hash24)> = recorded
        .into_iter()
        // The period before the current one is kept too: an equivocation
        // in it can still be reported (see `slashing`).
        .filter(|(entry_period, _)| entry_period.saturating_add(1) >= current_period)
        .collect();
    entries.push((period, root));
    entries.sort_unstable_by_key(|(entry_period, _)| *entry_period);
    (entries.len() <= KEY_ROOT_ENTRIES).then(|| key_roots_data(&entries))
}

/// Instructions of the key registry program (`solana-ax-keys-program`,
/// program id `AxKeys1111111111111111111111111111111111111`).
pub mod registry {
    use crate::{Hash24, HASH_LEN};

    const COMMIT_KEY_ROOT: u8 = 0;
    // 1 was SetChannelKey, removed when node identities became key hashes.
    const REPORT_NOTARIZATION: u8 = 2;
    const REGISTER_KEYS: u8 = 3;

    #[derive(Clone, Debug, PartialEq, Eq)]
    pub enum Instruction {
        /// For a validator that was not in genesis: turn its freshly
        /// created key roots account (system "create account with seed",
        /// base its vote account, seed `votes::KEY_ROOTS_SEED`, owner this
        /// program, all zero) into an empty key roots account. After this
        /// the validator commits roots with `CommitKeyRoot` like any other.
        /// Accounts: authority (signer; the node of the vote account), key
        /// roots account (writable), vote account.
        RegisterKeys,
        /// Record `root` as the validator's key root for `period`.
        /// Accounts: authority (signer; the node of the vote account, whose
        /// identity is the address of its Falcon-512 key), key roots
        /// account (writable), vote account, key config account
        /// (`votes::config_address`).
        CommitKeyRoot { period: u64, root: Hash24 },
        /// Report a validator's notarization vote for `block_id` in `slot`
        /// as evidence of equivocation (see [`super::slashing`]). The first
        /// vote reported for a validator and slot is held; a second one for
        /// another block records the offense. `signer` is the vote with its
        /// one-time key and Merkle path (`slashing::encode_signer`).
        /// Accounts: reporter (signer; anyone), slashing ledger (writable),
        /// the validator's vote account, its key roots account, the key
        /// config account.
        ReportNotarization {
            slot: u64,
            shred_version: u16,
            block_id: [u8; 32],
            signer: Vec<u8>,
        },
    }

    pub fn encode(instruction: &Instruction) -> Vec<u8> {
        match instruction {
            Instruction::CommitKeyRoot { period, root } => {
                let mut data = vec![COMMIT_KEY_ROOT];
                data.extend_from_slice(&period.to_le_bytes());
                data.extend_from_slice(root);
                data
            }
            Instruction::RegisterKeys => vec![REGISTER_KEYS],
            Instruction::ReportNotarization { slot, shred_version, block_id, signer } => {
                let mut data = vec![REPORT_NOTARIZATION];
                data.extend_from_slice(&slot.to_le_bytes());
                data.extend_from_slice(&shred_version.to_le_bytes());
                data.extend_from_slice(block_id);
                data.extend_from_slice(signer);
                data
            }
        }
    }

    pub fn decode(data: &[u8]) -> Option<Instruction> {
        let (tag, rest) = data.split_first()?;
        match *tag {
            COMMIT_KEY_ROOT if rest.len() == 8 + HASH_LEN => Some(Instruction::CommitKeyRoot {
                period: u64::from_le_bytes(rest[..8].try_into().unwrap()),
                root: rest[8..].try_into().unwrap(),
            }),
            REGISTER_KEYS if rest.is_empty() => Some(Instruction::RegisterKeys),
            REPORT_NOTARIZATION if rest.len() > 8 + 2 + 32 => Some(Instruction::ReportNotarization {
                slot: u64::from_le_bytes(rest[..8].try_into().unwrap()),
                shred_version: u16::from_le_bytes(rest[8..10].try_into().unwrap()),
                block_id: rest[10..42].try_into().unwrap(),
                signer: rest[42..].to_vec(),
            }),
            _ => None,
        }
    }
}

// ---------------------------------------------------------------------------
// Slashing.

/// Slashing for leader equivocation.
///
/// The Alpenglow white paper (v1.2, section 5.3) says a leader that signs
/// two incompatible block commitments commits "a slashable offense" and
/// that "slashing is also possible", and defines no rule. This follows the
/// two slashing proposals published for Solana, adapted to the evidence this
/// protocol has:
///
/// * **Evidence on chain**, after SIMD-0204 ("Slashable event
///   verification"): a program verifies the evidence and records it; it
///   changes no stake. There a duplicate block is shown with two shreds
///   signed by the leader. Here it is two notarization votes by the same
///   validator for different blocks of one slot, which is what a leader's
///   two block commitments are; both are made with the same one-time key.
///   One vote with its key and Merkle path is about 1.5 kB and two do not
///   fit a transaction next to the reporter's Falcon signature, so the two
///   votes are reported one at a time ([`report_notarization`]): the first
///   is held as pending, the second completes the offense. As in SIMD-0204
///   a (validator, slot) is recorded once, a report is accepted for one
///   epoch after the slot, and the reporter is paid nothing.
/// * **Penalty**, after SIMD-0212 ("Slashing"; in review until its pull
///   request was closed in January 2026 as "no longer applicable", so this
///   is the last published design, not an adopted one):
///   [`slashed_fraction`]. It is applied at the epoch boundary to every
///   stake delegation of an offending validator, and the lamports are
///   burned.
pub mod slashing {
    use super::*;

    /// Weight of a duplicate block in SIMD-0212. A second block commitment
    /// is that offense.
    pub const WEIGHT_DUPLICATE_BLOCK: u64 = 10;
    /// Votes waiting for a conflicting second vote. When full, the oldest
    /// makes room.
    pub const MAX_PENDING: usize = 64;
    /// Offenses recorded and not yet penalized. When full, reports fail
    /// until the next epoch boundary clears them.
    pub const MAX_OFFENSES: usize = 256;

    const LEDGER_MAGIC: [u8; 8] = *b"AXSLASH1";
    const PENDING_LEN: usize = 32 + 8 + 2 + 32;
    const OFFENSE_LEN: usize = 32 + 8 + 8;
    /// Size of the ledger account.
    pub const LEDGER_ACCOUNT_LEN: usize =
        8 + 2 + MAX_PENDING * PENDING_LEN + 2 + MAX_OFFENSES * OFFENSE_LEN;

    /// Address of the account that holds the ledger. It exists from
    /// genesis and is owned by the key registry program.
    pub fn ledger_address() -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(b"agave-slashing-ledger-v1");
        hasher.finalize().into()
    }

    /// A notarization vote seen on chain, waiting for a conflicting one.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct Pending {
        pub validator: [u8; 32],
        pub slot: u64,
        /// The vote's shred version. The program cannot tell which one is
        /// this cluster's, so it only pairs votes that name the same one:
        /// a vote cast on another cluster with the same keys is no second
        /// vote here.
        pub shred_version: u16,
        pub block_id: [u8; 32],
    }

    /// A proven equivocation: `validator` committed to two blocks in `slot`.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct Offense {
        pub validator: [u8; 32],
        pub slot: u64,
        /// Epoch in which the second vote was reported.
        pub reported_epoch: u64,
    }

    #[derive(Clone, Debug, Default, PartialEq, Eq)]
    pub struct Ledger {
        pub pending: Vec<Pending>,
        pub offenses: Vec<Offense>,
    }

    impl Ledger {
        pub fn to_bytes(&self) -> Vec<u8> {
            let mut out = Vec::with_capacity(LEDGER_ACCOUNT_LEN);
            out.extend_from_slice(&LEDGER_MAGIC);
            out.extend_from_slice(&(self.pending.len() as u16).to_le_bytes());
            for entry in &self.pending {
                out.extend_from_slice(&entry.validator);
                out.extend_from_slice(&entry.slot.to_le_bytes());
                out.extend_from_slice(&entry.shred_version.to_le_bytes());
                out.extend_from_slice(&entry.block_id);
            }
            out.resize(8 + 2 + MAX_PENDING * PENDING_LEN, 0);
            out.extend_from_slice(&(self.offenses.len() as u16).to_le_bytes());
            for entry in &self.offenses {
                out.extend_from_slice(&entry.validator);
                out.extend_from_slice(&entry.slot.to_le_bytes());
                out.extend_from_slice(&entry.reported_epoch.to_le_bytes());
            }
            out.resize(LEDGER_ACCOUNT_LEN, 0);
            out
        }

        pub fn from_bytes(data: &[u8]) -> Option<Self> {
            if data.len() != LEDGER_ACCOUNT_LEN || data[..8] != LEDGER_MAGIC {
                return None;
            }
            let count = |at: usize| usize::from(u16::from_le_bytes([data[at], data[at + 1]]));
            let u64_at = |at: usize| u64::from_le_bytes(data[at..at + 8].try_into().unwrap());
            let hash_at = |at: usize| -> [u8; 32] { data[at..at + 32].try_into().unwrap() };
            let num_pending = count(8);
            let offenses_at = 8 + 2 + MAX_PENDING * PENDING_LEN;
            let num_offenses = count(offenses_at);
            if num_pending > MAX_PENDING || num_offenses > MAX_OFFENSES {
                return None;
            }
            let pending = (0..num_pending)
                .map(|k| {
                    let at = 10 + k * PENDING_LEN;
                    Pending {
                        validator: hash_at(at),
                        slot: u64_at(at + 32),
                        shred_version: u16::from_le_bytes([data[at + 40], data[at + 41]]),
                        block_id: hash_at(at + 42),
                    }
                })
                .collect();
            let offenses = (0..num_offenses)
                .map(|k| {
                    let at = offenses_at + 2 + k * OFFENSE_LEN;
                    Offense {
                        validator: hash_at(at),
                        slot: u64_at(at + 32),
                        reported_epoch: u64_at(at + 40),
                    }
                })
                .collect();
            Some(Self { pending, offenses })
        }
    }

    /// What a report did.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Recorded {
        /// The first vote seen for that validator and slot; it is now held.
        FirstVote,
        /// It conflicts with the vote held: the offense is recorded.
        Offense,
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum ReportError {
        /// The vote does not verify against the validator's key root.
        BadVote(ProofError),
        /// The same vote is already held, or the offense is already
        /// recorded.
        NothingNew,
        /// No room for another offense before the next epoch boundary.
        Full,
    }

    /// Checks a validator's notarization vote for `block_id` in `slot` and
    /// records it in `ledger`. `key_root` is the root the validator
    /// committed on chain for the key period the slot is in, `period_slots`
    /// the cluster's key period length, `epoch` the current epoch. The
    /// caller checks that the slot is not too old to be reported.
    #[allow(clippy::too_many_arguments)]
    pub fn report_notarization(
        ledger: &mut Ledger,
        slot: u64,
        shred_version: u16,
        block_id: &[u8; 32],
        signer: &SignerProof,
        period_slots: u32,
        key_root: &Hash24,
        epoch: u64,
    ) -> Result<Recorded, ReportError> {
        check_signer(
            VoteKind::Notarize,
            slot,
            period_slots,
            &notarize_message(slot, block_id, shred_version),
            signer,
            key_root,
        )
        .map_err(ReportError::BadVote)?;
        let same = |validator: &[u8; 32], other_slot: u64| {
            *validator == signer.validator && other_slot == slot
        };
        if ledger.offenses.iter().any(|offense| same(&offense.validator, offense.slot)) {
            return Err(ReportError::NothingNew);
        }
        match ledger.pending.iter().position(|entry| {
            same(&entry.validator, entry.slot) && entry.shred_version == shred_version
        }) {
            Some(held) if ledger.pending[held].block_id == *block_id => Err(ReportError::NothingNew),
            Some(held) => {
                if ledger.offenses.len() >= MAX_OFFENSES {
                    return Err(ReportError::Full);
                }
                ledger.pending.remove(held);
                ledger.offenses.push(Offense {
                    validator: signer.validator,
                    slot,
                    reported_epoch: epoch,
                });
                Ok(Recorded::Offense)
            }
            None => {
                if ledger.pending.len() >= MAX_PENDING {
                    ledger.pending.remove(0);
                }
                ledger.pending.push(Pending {
                    validator: signer.validator,
                    slot,
                    shred_version,
                    block_id: *block_id,
                });
                Ok(Recorded::FirstVote)
            }
        }
    }

    /// One billion: fractions are in parts per billion.
    pub const PPB: u64 = 1_000_000_000;

    /// The fraction of stake, in parts per billion, that every offending
    /// validator's delegations lose (SIMD-0212):
    ///
    /// ```text
    /// S(v)    = stake(v) * sum over offenses of weight
    /// TSS     = sum of S(v) over offending validators
    /// NC_line = stake of the smallest validator in the smallest set of
    ///           validators holding more than 1/3 of the stake
    /// slash   = min(1, (3 * max(0, TSS - NC_line) / TS)^2)
    /// ```
    ///
    /// `stakes` lists every validator's stake in the period; `offenses`
    /// gives, per offending validator, the number of its offenses. Nothing
    /// is slashed while the offending stake stays below the line: the
    /// design aims "not to slash for minor operator errors". Because one
    /// offense weighs ten times the offender's stake, a validator with a
    /// tenth of the line's stake already reaches it.
    pub fn slashed_fraction(stakes: &[u64], offenses: &[(u64, u64)]) -> u64 {
        let total: u128 = stakes.iter().map(|stake| u128::from(*stake)).sum();
        if total == 0 {
            return 0;
        }
        let slashable: u128 = offenses
            .iter()
            .map(|(stake, count)| {
                u128::from(*stake) * u128::from(*count) * u128::from(WEIGHT_DUPLICATE_BLOCK)
            })
            .sum();
        let mut sorted: Vec<u64> = stakes.to_vec();
        sorted.sort_unstable_by(|a, b| b.cmp(a));
        let mut held = 0u128;
        let mut line = 0u128;
        for stake in sorted {
            held += u128::from(stake);
            line = u128::from(stake);
            if held * 3 > total {
                break;
            }
        }
        let over = slashable.saturating_sub(line).saturating_mul(3);
        if over >= total {
            return PPB;
        }
        // over < total < 2^64 * validators, so this cannot overflow.
        let ratio = over * u128::from(PPB) / total;
        (ratio * ratio / u128::from(PPB)) as u64
    }

    /// Encodes a vote for a report transaction.
    pub fn encode_signer(signer: &SignerProof) -> Vec<u8> {
        let mut out = signer.validator.to_vec();
        out.extend_from_slice(&signer.key);
        out.push(signer.path.len() as u8);
        for node in &signer.path {
            out.extend_from_slice(node);
        }
        out.extend_from_slice(&signer.proof);
        out
    }

    pub fn decode_signer(data: &[u8]) -> Option<SignerProof> {
        let (validator, rest) = data.split_at_checked(32)?;
        let (key, rest) = rest.split_at_checked(HASH_LEN)?;
        let (levels, rest) = rest.split_first()?;
        let (path, proof) = rest.split_at_checked(usize::from(*levels) * HASH_LEN)?;
        Some(SignerProof {
            validator: validator.try_into().ok()?,
            key: key.try_into().ok()?,
            path: path
                .chunks_exact(HASH_LEN)
                .map(|node| node.try_into().unwrap())
                .collect(),
            proof: proof.to_vec(),
        })
    }
}

// ---------------------------------------------------------------------------
// Assembling proofs on a node.

/// Slots a collector holds votes for at most.
const MAX_COLLECTED_SLOTS: usize = 256;

/// Votes of one kind: validator -> (stake, vote).
type Signers = HashMap<[u8; 32], (u64, SignerProof)>;

#[derive(Default)]
struct BlockVotes {
    notarize: Signers,
    approvals: Signers,
}

#[derive(Default)]
struct SlotVotes {
    blocks: HashMap<[u8; 32], BlockVotes>,
    finalize: Signers,
}

fn stake_of(signers: &Signers) -> u64 {
    signers.values().map(|(stake, _)| *stake).sum()
}

fn reaches(stake: u64, total_stake: u64, percent: u64) -> bool {
    total_stake > 0 && u128::from(stake) * 100 >= u128::from(total_stake) * u128::from(percent)
}

/// The fewest votes of `signers` (largest stakes first) that reach
/// `percent` of `total_stake`, or `None` if all of them do not.
fn enough(signers: &Signers, total_stake: u64, percent: u64) -> Option<Vec<SignerProof>> {
    let mut by_stake: Vec<&(u64, SignerProof)> = signers.values().collect();
    by_stake.sort_unstable_by(|a, b| b.0.cmp(&a.0).then(a.1.validator.cmp(&b.1.validator)));
    let mut stake = 0u64;
    let mut chosen = Vec::new();
    for (signer_stake, signer) in by_stake {
        if reaches(stake, total_stake, percent) {
            break;
        }
        stake += signer_stake;
        chosen.push(signer.clone());
    }
    reaches(stake, total_stake, percent).then(|| {
        chosen.sort_unstable_by_key(|signer| signer.validator);
        chosen
    })
}

fn encoded_len(signers: &[SignerProof]) -> usize {
    signers
        .iter()
        .map(|signer| 32 + 2 + signer.proof.len() + HASH_LEN + 1 + signer.path.len() * HASH_LEN)
        .sum()
}

/// Gathers the notarization votes, notarization approvals and finalization
/// votes a node has verified, and builds the proof for the newest block
/// they finalize: the smallest of the forms the votes held allow, with no
/// more votes than a form needs. Votes for older slots are dropped once a
/// newer block is proven, so memory stays at a few slots' worth of votes
/// (about 1.5 kB per notarization vote or approval, 0.5 kB per finalization
/// vote).
#[derive(Default)]
pub struct Collector {
    slots: BTreeMap<u64, SlotVotes>,
    /// The newest block the votes held prove final.
    proven: Option<(u64, [u8; 32])>,
    shred_version: u16,
    total_stake: u64,
}

impl Collector {
    fn accepts(&self, slot: u64) -> bool {
        self.proven.is_none_or(|(proven_slot, _)| slot >= proven_slot)
    }

    /// Records a verified notarization vote for `block_id` in `slot`.
    pub fn add_notarize(
        &mut self,
        slot: u64,
        block_id: [u8; 32],
        shred_version: u16,
        stake: u64,
        total_stake: u64,
        signer: SignerProof,
    ) {
        if !self.accepts(slot) {
            return;
        }
        self.shred_version = shred_version;
        self.slots
            .entry(slot)
            .or_default()
            .blocks
            .entry(block_id)
            .or_default()
            .notarize
            .entry(signer.validator)
            .or_insert((stake, signer));
        self.after_add(slot, total_stake);
    }

    /// Records a verified notarization approval for `block_id` in `slot`.
    pub fn add_approval(
        &mut self,
        slot: u64,
        block_id: [u8; 32],
        shred_version: u16,
        stake: u64,
        total_stake: u64,
        signer: SignerProof,
    ) {
        if !self.accepts(slot) {
            return;
        }
        self.shred_version = shred_version;
        self.slots
            .entry(slot)
            .or_default()
            .blocks
            .entry(block_id)
            .or_default()
            .approvals
            .entry(signer.validator)
            .or_insert((stake, signer));
        self.after_add(slot, total_stake);
    }

    /// Records a verified finalization vote for `slot`.
    pub fn add_finalize(&mut self, slot: u64, stake: u64, total_stake: u64, signer: SignerProof) {
        if !self.accepts(slot) {
            return;
        }
        self.slots
            .entry(slot)
            .or_default()
            .finalize
            .entry(signer.validator)
            .or_insert((stake, signer));
        self.after_add(slot, total_stake);
    }

    fn after_add(&mut self, slot: u64, total_stake: u64) {
        self.total_stake = total_stake;
        if self.proven.is_none_or(|(proven_slot, _)| slot > proven_slot) {
            let votes = &self.slots[&slot];
            let finalized = reaches(stake_of(&votes.finalize), total_stake, SLOW_FINALIZATION_PERCENT);
            let proven_block = votes.blocks.iter().find_map(|(block_id, block)| {
                let notarize = stake_of(&block.notarize);
                (reaches(notarize, total_stake, FAST_FINALIZATION_PERCENT)
                    || (finalized
                        && (reaches(notarize, total_stake, SLOW_FINALIZATION_PERCENT)
                            || reaches(stake_of(&block.approvals), total_stake, APPROVAL_PERCENT))))
                .then_some(*block_id)
            });
            if let Some(block_id) = proven_block {
                self.proven = Some((slot, block_id));
                // Keep the proven slot's votes: later ones may allow a
                // smaller proof.
                self.slots = self.slots.split_off(&slot);
            }
        }
        while self.slots.len() > MAX_COLLECTED_SLOTS {
            self.slots.pop_first();
        }
    }

    /// The proof for the newest block this node can prove final, in the
    /// smallest form the votes it holds allow.
    pub fn latest(&self) -> Option<Arc<FinalizationProof>> {
        let (slot, block_id) = self.proven?;
        let votes = self.slots.get(&slot)?;
        let block = votes.blocks.get(&block_id)?;
        let total = self.total_stake;
        let finalize = enough(&votes.finalize, total, SLOW_FINALIZATION_PERCENT);
        let forms = [
            enough(&block.notarize, total, FAST_FINALIZATION_PERCENT)
                .map(|notarize| (notarize, Vec::new(), Vec::new())),
            enough(&block.notarize, total, SLOW_FINALIZATION_PERCENT)
                .zip(finalize.clone())
                .map(|(notarize, finalize)| (notarize, Vec::new(), finalize)),
            enough(&block.approvals, total, APPROVAL_PERCENT)
                .zip(finalize)
                .map(|(approvals, finalize)| (Vec::new(), approvals, finalize)),
        ];
        let (notarize, approvals, finalize) = forms.into_iter().flatten().min_by_key(|form| {
            encoded_len(&form.0) + encoded_len(&form.1) + encoded_len(&form.2)
        })?;
        Some(Arc::new(FinalizationProof {
            slot,
            block_id,
            shred_version: self.shred_version,
            notarize,
            approvals,
            finalize,
        }))
    }
}

/// The collector of the node with identity `node`. PoC shortcut: a registry
/// keyed by node identity saves passing a handle through the validator's
/// vote verifier, voting loop and RPC service (tests run several validators
/// in one process, so a single global would not do).
pub fn collector_for(node: &[u8; 32]) -> Arc<Mutex<Collector>> {
    static COLLECTORS: LazyLock<Mutex<HashMap<[u8; 32], Arc<Mutex<Collector>>>>> =
        LazyLock::new(Default::default);
    COLLECTORS.lock().unwrap().entry(*node).or_default().clone()
}

#[cfg(test)]
mod tests {
    use {
        super::*,
        crate::{
            rotation::{table_root, KeyTree},
            votes::VoteSigner,
        },
    };

    const PERIOD_SLOTS: u32 = 8;
    const SLOT: u64 = 13; // period 1, slot index 5
    const BLOCK: [u8; 32] = [0xb1; 32];
    const SHRED_VERSION: u16 = 77;

    struct Validator {
        account: [u8; 32],
        signer: VoteSigner,
        tree: KeyTree,
        table: crate::votes::KeyTable,
        stake: u64,
    }

    fn validators(stakes: &[u64]) -> Vec<Validator> {
        stakes
            .iter()
            .enumerate()
            .map(|(i, stake)| {
                let account = [i as u8 + 1; 32];
                let signer = VoteSigner::new([i as u8 + 100; 32], account, PERIOD_SLOTS);
                let table = signer.key_table(SLOT / u64::from(PERIOD_SLOTS));
                Validator {
                    account,
                    tree: KeyTree::build(&table),
                    table,
                    signer,
                    stake: *stake,
                }
            })
            .collect()
    }

    fn vote(validator: &Validator, kind: VoteKind, block: &[u8; 32]) -> SignerProof {
        let message = notarize_message(SLOT, block, SHRED_VERSION);
        let proof = validator.signer.sign_vote(kind, SLOT, &message).unwrap();
        let slot_index = (SLOT % u64::from(PERIOD_SLOTS)) as u32;
        let (key, path) = validator
            .tree
            .key_proof(&validator.table, slot_index, proof[0])
            .unwrap();
        SignerProof {
            validator: validator.account,
            proof,
            key,
            path,
        }
    }

    /// A notarization approval of `validator` for `block`.
    fn approval(validator: &Validator, block: &[u8; 32]) -> SignerProof {
        let message = notarize_approval_message(SLOT, block, SHRED_VERSION);
        let proof = validator
            .signer
            .sign_vote(VoteKind::NotarizeApproval, SLOT, &message)
            .unwrap();
        let slot_index = (SLOT % u64::from(PERIOD_SLOTS)) as u32;
        let (key, path) = validator
            .tree
            .key_proof(&validator.table, slot_index, proof[0])
            .unwrap();
        SignerProof {
            validator: validator.account,
            proof,
            key,
            path,
        }
    }

    fn proof(validators: &[Validator], notarize: &[usize], finalize: &[usize]) -> FinalizationProof {
        FinalizationProof {
            slot: SLOT,
            block_id: BLOCK,
            shred_version: SHRED_VERSION,
            approvals: Vec::new(),
            notarize: notarize
                .iter()
                .map(|i| vote(&validators[*i], VoteKind::Notarize, &BLOCK))
                .collect(),
            finalize: finalize
                .iter()
                .map(|i| vote(&validators[*i], VoteKind::Finalize, &BLOCK))
                .collect(),
        }
    }

    fn check(validators: &[Validator], proof: &FinalizationProof) -> Result<Finality, ProofError> {
        let total = validators.iter().map(|v| v.stake).sum();
        verify(proof, PERIOD_SLOTS, total, |account| {
            validators
                .iter()
                .find(|v| v.account == *account)
                .map(|v| (v.stake, table_root(&v.table)))
        })
    }

    #[test]
    fn fast_and_slow_finality_are_proven() {
        let validators = validators(&[20, 20, 20, 20, 20]);
        assert_eq!(
            check(&validators, &proof(&validators, &[0, 1, 2, 3], &[])),
            Ok(Finality::Fast { notarize_stake: 80 })
        );
        assert_eq!(
            check(&validators, &proof(&validators, &[0, 1, 2], &[2, 3, 4])),
            Ok(Finality::Slow {
                notarize_stake: 60,
                finalize_stake: 60
            })
        );
        // 60% notarization alone, or with too few finalization votes, proves nothing.
        assert_eq!(
            check(&validators, &proof(&validators, &[0, 1, 2], &[0, 1])),
            Err(ProofError::NotEnoughStake {
                notarize_stake: 60,
                approval_stake: 0,
                finalize_stake: 40,
                total_stake: 100
            })
        );
        assert!(check(&validators, &proof(&validators, &[], &[0, 1, 2, 3, 4])).is_err());
    }

    #[test]
    fn a_proof_survives_encoding_and_has_the_expected_size() {
        let validators = validators(&[1, 1, 1, 1, 1]);
        let proof = proof(&validators, &[0, 1, 2], &[2, 3, 4]);
        let bytes = proof.to_bytes();
        assert_eq!(FinalizationProof::from_bytes(&bytes), Some(proof.clone()));
        assert_eq!(FinalizationProof::from_bytes(&bytes[..bytes.len() - 1]), None);
        // Per notarization vote: account 32, length 2, proof 953, key 24,
        // path count 1 and 4 + 3 nodes at this test's 8-slot period.
        let notarize_len = 32 + 2 + 953 + 24 + 1 + 7 * 24;
        let finalize_len = 32 + 2 + 25 + 24 + 1 + 7 * 24;
        assert_eq!(bytes.len(), 8 + 8 + 32 + 2 + 4 + 3 * notarize_len + 4 + 4 + 3 * finalize_len);
    }

    #[test]
    fn forged_or_misplaced_votes_are_rejected() {
        let validators = validators(&[25, 25, 25, 25]);
        let good = proof(&validators, &[0, 1, 2, 3], &[]);
        assert!(check(&validators, &good).is_ok());

        // The same validator counted twice.
        let mut twice = good.clone();
        twice.notarize[3] = twice.notarize[0].clone();
        assert_eq!(check(&validators, &twice), Err(ProofError::DuplicateSigner([1; 32])));

        // Votes for another block do not prove this one. (The signer refuses
        // to use a one-time key twice, so the conflicting vote comes from a
        // second copy of the validator.)
        let equivocating = super::tests::validators(&[25, 25, 25, 25]);
        let mut other_block = good.clone();
        other_block.notarize[1] = vote(&equivocating[1], VoteKind::Notarize, &[0xee; 32]);
        assert_eq!(check(&validators, &other_block), Err(ProofError::BadSignature([2; 32])));
        // Nor do they if the proof claims the other slot or cluster.
        let mut other_slot = good.clone();
        other_slot.slot += 1;
        assert!(matches!(check(&validators, &other_slot), Err(ProofError::BadSignature(_))));
        let mut other_cluster = good.clone();
        other_cluster.shred_version += 1;
        assert!(matches!(check(&validators, &other_cluster), Err(ProofError::BadSignature(_))));

        // A signature under a key the validator never committed.
        let outsider = VoteSigner::new([9; 32], [1; 32], PERIOD_SLOTS);
        let outsider_table = outsider.key_table(1);
        let outsider = Validator {
            account: [1; 32],
            tree: KeyTree::build(&outsider_table),
            table: outsider_table,
            signer: outsider,
            stake: 0,
        };
        let mut forged = good.clone();
        forged.notarize[0] = vote(&outsider, VoteKind::Notarize, &BLOCK);
        assert_eq!(check(&validators, &forged), Err(ProofError::BadKeyPath([1; 32])));

        // A tampered signature, a tampered path, and a vote of the wrong kind.
        let mut bad_signature = good.clone();
        bad_signature.notarize[2].proof[40] ^= 1;
        assert_eq!(check(&validators, &bad_signature), Err(ProofError::BadSignature([3; 32])));
        let mut bad_path = good.clone();
        bad_path.notarize[2].path[5][0] ^= 1;
        assert_eq!(check(&validators, &bad_path), Err(ProofError::BadKeyPath([3; 32])));
        let mut wrong_kind = good.clone();
        wrong_kind.notarize[2] = vote(&validators[2], VoteKind::NotarizeFallback, &BLOCK);
        assert_eq!(check(&validators, &wrong_kind), Err(ProofError::BadSignature([3; 32])));

        // A signer the verifier has no stake or root for.
        let mut unknown = good;
        unknown.notarize[0].validator = [0x55; 32];
        assert_eq!(check(&validators, &unknown), Err(ProofError::UnknownSigner([0x55; 32])));
    }

    #[test]
    fn approvals_and_finalization_votes_make_the_compact_proof() {
        let validators = validators(&[20, 20, 20, 20, 20]);
        let mut compact = proof(&validators, &[], &[2, 3, 4]);
        compact.approvals = vec![approval(&validators[0], &BLOCK)];
        assert_eq!(
            check(&validators, &compact),
            Ok(Finality::Compact {
                approval_stake: 20,
                finalize_stake: 60
            })
        );
        assert_eq!(FinalizationProof::from_bytes(&compact.to_bytes()), Some(compact.clone()));
        // It is less than half the size of the 60% + 60% form.
        let slow = proof(&validators, &[0, 1, 2], &[2, 3, 4]);
        assert!(compact.to_bytes().len() * 2 < slow.to_bytes().len());

        // Approvals alone, or with too few finalization votes, prove nothing.
        let mut too_few = compact.clone();
        too_few.finalize.pop();
        assert!(matches!(check(&validators, &too_few), Err(ProofError::NotEnoughStake { .. })));
        // An approval for another block, a notarization vote passed off as
        // an approval, and an approval passed off as a notarization vote
        // are all refused.
        let mut other_block = compact.clone();
        other_block.approvals = vec![approval(&super::tests::validators(&[20])[0], &[0xee; 32])];
        assert_eq!(check(&validators, &other_block), Err(ProofError::BadSignature([1; 32])));
        let mut vote_as_approval = compact.clone();
        vote_as_approval.approvals = vec![vote(&validators[1], VoteKind::Notarize, &BLOCK)];
        assert_eq!(check(&validators, &vote_as_approval), Err(ProofError::BadSignature([2; 32])));
        let mut approval_as_vote = proof(&validators, &[1, 2, 3], &[]);
        approval_as_vote.notarize.push(approval(&validators[4], &BLOCK));
        assert_eq!(check(&validators, &approval_as_vote), Err(ProofError::BadSignature([5; 32])));
    }

    #[test]
    fn the_collector_builds_the_smallest_proof_for_the_newest_block() {
        let validators = validators(&[20, 20, 20, 20, 20]);
        let mut collector = Collector::default();
        let add_notarize = |collector: &mut Collector, i: usize, block: [u8; 32]| {
            collector.add_notarize(
                SLOT,
                block,
                SHRED_VERSION,
                validators[i].stake,
                100,
                vote(&validators[i], VoteKind::Notarize, &block),
            );
        };
        let add_finalize = |collector: &mut Collector, i: usize| {
            collector.add_finalize(SLOT, 20, 100, vote(&validators[i], VoteKind::Finalize, &BLOCK));
        };
        for i in 0..3 {
            add_notarize(&mut collector, i, BLOCK);
            // A repeated vote does not add stake.
            add_notarize(&mut collector, i, BLOCK);
        }
        assert!(collector.latest().is_none(), "60% notarization is not final");
        for i in 2..4 {
            add_finalize(&mut collector, i);
        }
        assert!(collector.latest().is_none());
        add_finalize(&mut collector, 4);
        let slow = collector.latest().expect("60% + 60% is final");
        assert_eq!((slow.notarize.len(), slow.approvals.len(), slow.finalize.len()), (3, 0, 3));
        assert!(matches!(check(&validators, &slow), Ok(Finality::Slow { .. })));

        // One approval arrives: the same block can now be proven with a
        // third of the bytes.
        collector.add_approval(SLOT, BLOCK, SHRED_VERSION, 20, 100, approval(&validators[1], &BLOCK));
        let compact = collector.latest().unwrap();
        assert_eq!((compact.notarize.len(), compact.approvals.len(), compact.finalize.len()), (0, 1, 3));
        assert!(matches!(check(&validators, &compact), Ok(Finality::Compact { .. })));
        assert!(compact.to_bytes().len() < slow.to_bytes().len() / 2);
        // More votes than a form needs are left out of the proof.
        for i in 0..5 {
            add_finalize(&mut collector, i);
        }
        assert_eq!(collector.latest().unwrap().finalize.len(), 3);
        // Votes for older slots are not kept once a block is proven.
        collector.add_finalize(SLOT - 1, 20, 100, vote(&validators[0], VoteKind::Finalize, &BLOCK));
        assert_eq!(collector.slots.len(), 1);

        // Fast finalization, with votes split between two blocks first.
        let mut collector = Collector::default();
        add_notarize(&mut collector, 4, [0xee; 32]);
        for i in 0..4 {
            assert!(collector.latest().is_none());
            add_notarize(&mut collector, i, BLOCK);
        }
        let fast = collector.latest().unwrap();
        assert_eq!((fast.block_id, fast.notarize.len(), fast.finalize.len()), (BLOCK, 4, 0));
        assert_eq!(check(&validators, &fast), Ok(Finality::Fast { notarize_stake: 80 }));
    }

    #[test]
    fn equivocation_is_reported_one_vote_at_a_time() {
        use slashing::{Ledger, Recorded, ReportError};
        let (one_copy, other_copy) = (validators(&[1]), validators(&[1]));
        let key_root = table_root(&one_copy[0].table);
        let other_block = [0xcc; 32];
        let first = vote(&one_copy[0], VoteKind::Notarize, &BLOCK);
        let second = vote(&other_copy[0], VoteKind::Notarize, &other_block);
        let report = |ledger: &mut Ledger, block: &[u8; 32], signer: &SignerProof, epoch| {
            slashing::report_notarization(
                ledger,
                SLOT,
                SHRED_VERSION,
                block,
                signer,
                PERIOD_SLOTS,
                &key_root,
                epoch,
            )
        };
        let mut ledger = Ledger::default();
        // One vote is no offense: it is what an honest leader publishes.
        assert_eq!(report(&mut ledger, &BLOCK, &first, 3), Ok(Recorded::FirstVote));
        assert_eq!(report(&mut ledger, &BLOCK, &first, 3), Err(ReportError::NothingNew));
        assert!(ledger.offenses.is_empty());
        // A vote that is not the validator's frames nobody.
        assert_eq!(
            report(&mut ledger, &[0xdd; 32], &second, 3),
            Err(ReportError::BadVote(ProofError::BadSignature([1; 32])))
        );
        // The second vote, for another block, completes the offense.
        assert_eq!(report(&mut ledger, &other_block, &second, 4), Ok(Recorded::Offense));
        assert_eq!(
            ledger.offenses,
            vec![slashing::Offense { validator: [1; 32], slot: SLOT, reported_epoch: 4 }]
        );
        assert!(ledger.pending.is_empty());
        // Recorded once, whichever vote is sent again.
        assert_eq!(report(&mut ledger, &BLOCK, &first, 4), Err(ReportError::NothingNew));
        assert_eq!(report(&mut ledger, &other_block, &second, 4), Err(ReportError::NothingNew));
        // Against another key root nothing verifies.
        assert!(matches!(
            slashing::report_notarization(
                &mut Ledger::default(), SLOT, SHRED_VERSION, &BLOCK, &first, PERIOD_SLOTS, &[9; 24], 3
            ),
            Err(ReportError::BadVote(ProofError::BadKeyPath(_)))
        ));

        // The ledger survives being written to its account and read back,
        // and a vote survives the trip through a transaction.
        ledger.pending.push(slashing::Pending { validator: [7; 32], slot: 9, shred_version: 5, block_id: [8; 32] });
        let bytes = ledger.to_bytes();
        assert_eq!(bytes.len(), slashing::LEDGER_ACCOUNT_LEN);
        assert_eq!(Ledger::from_bytes(&bytes), Some(ledger));
        assert_eq!(Ledger::from_bytes(&Ledger::default().to_bytes()), Some(Ledger::default()));
        assert_eq!(Ledger::from_bytes(&bytes[1..]), None);
        let encoded = slashing::encode_signer(&first);
        assert_eq!(slashing::decode_signer(&encoded), Some(first.clone()));
        // With the paper's 18,000-slot key period the path has 19 nodes:
        // such a vote and the reporter's Falcon signature fit a transaction
        // (4,096 bytes), two votes would not.
        let full_size = encoded.len() + (19 - first.path.len()) * HASH_LEN;
        assert!(full_size + 1_566 + 500 < 4_096 && 2 * full_size + 1_566 > 4_096);
        let instruction = registry::Instruction::ReportNotarization {
            slot: SLOT,
            shred_version: SHRED_VERSION,
            block_id: BLOCK,
            signer: encoded,
        };
        assert_eq!(registry::decode(&registry::encode(&instruction)), Some(instruction));

        // A full list of pending votes drops its oldest entry.
        let mut ledger = Ledger::default();
        for k in 0..slashing::MAX_PENDING as u64 {
            ledger.pending.push(slashing::Pending {
                validator: [3; 32],
                slot: 1_000 + k,
                shred_version: 0,
                block_id: [0; 32],
            });
        }
        assert_eq!(report(&mut ledger, &BLOCK, &first, 3), Ok(Recorded::FirstVote));
        assert_eq!(ledger.pending.len(), slashing::MAX_PENDING);
        assert_eq!(ledger.pending[0].slot, 1_001);
    }

    #[test]
    fn slashed_fraction_follows_simd_0212() {
        use slashing::{slashed_fraction, PPB};
        // 100 validators of 1% each: the line is 1% of the stake (the 34
        // largest hold more than a third; the smallest of them has 1%).
        let stakes = vec![1_000_000u64; 100];
        // Nobody offended: nothing.
        assert_eq!(slashed_fraction(&stakes, &[]), 0);
        // The SIMD's worked points with a 1% line: 4.66% of stake in
        // violation -> about 1.2%, 10% -> about 7.3% (weights folded in
        // here by giving the offending stake directly: stake * count * 10).
        // `at(x)`: x thousandths of a percent of the total stake are in
        // violation (one offender whose stake * 10 equals that amount).
        let at = |thousandths_of_percent: u64| {
            slashed_fraction(&stakes, &[(thousandths_of_percent * 100, 1)])
        };
        let percent = |ppb: u64| ppb as f64 / PPB as f64 * 100.0;
        assert!((percent(at(4_666)) - 1.21).abs() < 0.02, "{}", percent(at(4_666)));
        assert!((percent(at(10_000)) - 7.29).abs() < 0.02, "{}", percent(at(10_000)));
        // At or below the line nothing is slashed.
        assert_eq!(at(1_000), 0);
        assert_eq!(at(500), 0);
        // A third of the stake and more: everything.
        assert_eq!(at(34_400), PPB);
        assert_eq!(at(90_000), PPB);
        // A real offense by one of the 1% validators: its stake counts ten
        // times, 10% of the total, so 7.29% of its delegations are burned.
        assert_eq!(slashed_fraction(&stakes, &[(1_000_000, 1)]), at(10_000));
        // Two offenses by it, or one each by two validators, count double.
        assert_eq!(slashed_fraction(&stakes, &[(1_000_000, 2)]), at(20_000));
        assert_eq!(slashed_fraction(&stakes, &[(1_000_000, 1), (1_000_000, 1)]), at(20_000));
        assert!(at(20_000) > at(10_000) && at(20_000) < PPB);
        // Four equal validators (a test cluster): the line is 25%, one
        // offense weighs 250% of the total, everything is burned.
        assert_eq!(slashed_fraction(&[10, 10, 10, 10], &[(10, 1)]), PPB);
        // A tiny validator among large ones stays under the line.
        let mut uneven = vec![1_000_000u64; 10];
        uneven.push(10);
        assert_eq!(slashed_fraction(&uneven, &[(10, 1)]), 0);
        // No stake at all: nothing to compute.
        assert_eq!(slashed_fraction(&[], &[(5, 1)]), 0);
        // Large numbers do not overflow.
        let huge = vec![u64::MAX / 4; 3];
        assert_eq!(slashed_fraction(&huge, &[(u64::MAX / 4, 200)]), PPB);
    }

    #[test]
    fn two_votes_for_one_slot_prove_equivocation() {
        // Two copies of the same validator sign different blocks (one
        // signer would refuse to use its one-time key twice).
        let (honest_copy, other_copy) = (validators(&[1]), validators(&[1]));
        let key_root = table_root(&honest_copy[0].table);
        let other_block = [0xcc; 32];
        let proof = EquivocationProof {
            slot: SLOT,
            shred_version: SHRED_VERSION,
            first: (BLOCK, vote(&honest_copy[0], VoteKind::Notarize, &BLOCK)),
            second: (other_block, vote(&other_copy[0], VoteKind::Notarize, &other_block)),
        };
        assert_eq!(verify_equivocation(&proof, PERIOD_SLOTS, &key_root), Ok(()));
        assert_eq!(proof.validator(), [1; 32]);
        // Both votes were made with the same one-time key.
        assert_eq!(proof.first.1.key, proof.second.1.key);
        let bytes = proof.to_bytes();
        assert_eq!(EquivocationProof::from_bytes(&bytes), Some(proof.clone()));
        assert_eq!(EquivocationProof::from_bytes(&bytes[..bytes.len() - 1]), None);

        // The same vote twice is no conflict.
        let mut same = proof.clone();
        same.second = same.first.clone();
        assert_eq!(
            verify_equivocation(&same, PERIOD_SLOTS, &key_root),
            Err(EquivocationError::NotAConflict)
        );
        // Votes of two validators are no conflict either.
        let two = validators(&[1, 1]);
        let mut different_validators = proof.clone();
        different_validators.second = (other_block, vote(&two[1], VoteKind::Notarize, &other_block));
        assert_eq!(
            verify_equivocation(&different_validators, PERIOD_SLOTS, &key_root),
            Err(EquivocationError::NotAConflict)
        );
        // A second vote that is not the validator's (claimed for a block it
        // never signed) frames nobody.
        let mut framed = proof.clone();
        framed.second.0 = [0xdd; 32];
        assert_eq!(
            verify_equivocation(&framed, PERIOD_SLOTS, &key_root),
            Err(EquivocationError::BadVote(ProofError::BadSignature([1; 32])))
        );
        // Checked against another key root, nothing verifies.
        assert!(matches!(
            verify_equivocation(&proof, PERIOD_SLOTS, &[9; 24]),
            Err(EquivocationError::BadVote(ProofError::BadKeyPath(_)))
        ));

        // The store keeps one proof per validator and slot.
        let mut store = EvidenceStore::default();
        store.add(proof.clone());
        store.add(proof.clone());
        assert_eq!(store.proofs().len(), 1);
        let mut later = proof;
        later.slot += 1;
        store.add(later);
        assert_eq!(store.proofs().len(), 2);
    }

    #[test]
    fn key_roots_account_layout_round_trips() {
        let entries = [(0u64, [1u8; 24]), (1, [2; 24]), (7, [3; 24])];
        let data = key_roots_data(&entries);
        assert_eq!(data.len(), KEY_ROOTS_ACCOUNT_LEN);
        // Period 0 is a real entry; only an all-zero root is empty.
        assert_eq!(parse_key_roots(&data), entries);
        assert!(parse_key_roots(&data[1..]).is_empty());
        assert_ne!(key_roots_address(&[1; 32]), key_roots_address(&[2; 32]));

        // Recording a root: only for the next few periods, once each;
        // finished periods fall out.
        let in_period_1 = |period, root| add_key_root(&data, 1, 4, period, root);
        assert_eq!(in_period_1(1, [9; 24]), None, "the current period is closed");
        assert_eq!(in_period_1(6, [9; 24]), None, "too far ahead");
        assert_eq!(in_period_1(7, [9; 24]), None);
        assert_eq!(in_period_1(3, [0; 24]), None, "an all-zero root is the empty marker");
        let updated = in_period_1(3, [9; 24]).unwrap();
        // The period before the current one stays, so that a vote from it
        // can still be checked when it is reported as an offense; a root
        // further ahead that was already there stays too.
        assert_eq!(
            parse_key_roots(&updated),
            [(0, [1; 24]), (1, [2; 24]), (3, [9; 24]), (7, [3; 24])]
        );
        // One period later period 0 falls out.
        let later = add_key_root(&data, 2, 4, 4, [9; 24]).unwrap();
        assert_eq!(parse_key_roots(&later), [(1, [2; 24]), (4, [9; 24]), (7, [3; 24])]);
        assert_eq!(add_key_root(&updated, 1, 4, 3, [8; 24]), None, "first commitment wins");
        assert_eq!(add_key_root(&data[1..], 1, 4, 3, [9; 24]), None);

        // The registry program's instructions round-trip.
        for instruction in [
            registry::Instruction::CommitKeyRoot { period: 77, root: [5; 24] },
            registry::Instruction::RegisterKeys,
        ] {
            assert_eq!(registry::decode(&registry::encode(&instruction)), Some(instruction));
        }
        assert_eq!(registry::decode(&[0, 1, 2]), None);
        assert_eq!(registry::decode(&[9]), None);
    }
}
