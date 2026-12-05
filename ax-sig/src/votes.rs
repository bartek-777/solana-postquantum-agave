//! Using Ax for validator votes: which one-time key signs which vote, the
//! table of one-time public values that other validators hold, and the
//! signer that refuses to use a one-time key twice.
//!
//! Key layout per slot (white paper v1.2, table 14 and figure 15): nine full
//! one-time keys and four zero-bit commitments.
//!
//! | index | used for                                   |
//! |-------|--------------------------------------------|
//! | 0     | notarization vote                          |
//! | 1-3   | notarization-fallback votes (up to three)  |
//! | 4     | notarization approval                      |
//! | 5-8   | notarization-fallback approvals (up to 4)  |
//! | 9     | skip vote (zero-bit)                       |
//! | 10    | skip-fallback vote (zero-bit)              |
//! | 11    | finalization vote (zero-bit)               |
//! | 12    | skip approval (zero-bit)                   |
//!
//! One thing shares a key the paper does not account for: Agave's genesis
//! vote (used only while migrating from TowerBFT, never in a slot that also
//! has approvals) shares index 4.

use {
    crate::{
        message_digest, public_key, sign, verify, verify_zero_bit, zero_bit_commitment,
        zero_bit_secret, Hash24, KeyTweak, Signature, FULL_KEYS_PER_SLOT, HASH_LEN, KEYS_PER_SLOT,
        SIGNATURE_LEN,
    },
    rayon::prelude::*,
    std::{collections::HashMap, ops::RangeInclusive, sync::Mutex},
};

pub const KEY_NOTARIZE: u8 = 0;
pub const KEY_NOTARIZE_FALLBACK_FIRST: u8 = 1;
pub const KEY_NOTARIZE_FALLBACK_LAST: u8 = 3;
pub const KEY_GENESIS: u8 = 4;
pub const KEY_NOTARIZE_APPROVAL: u8 = 4;
pub const KEY_NOTARIZE_FALLBACK_APPROVAL_FIRST: u8 = 5;
pub const KEY_NOTARIZE_FALLBACK_APPROVAL_LAST: u8 = 8;
pub const KEY_SKIP: u8 = 9;
pub const KEY_SKIP_FALLBACK: u8 = 10;
pub const KEY_FINALIZE: u8 = 11;
pub const KEY_SKIP_APPROVAL: u8 = 12;

/// Default length of a key period in slots: the epoch length the paper
/// suggests (18,000 slots, one hour at 200 ms). A validator
/// uses a fresh table of one-time keys for every period; see
/// [`crate::rotation`] for how the next period's table reaches the other
/// validators. A table is 312 bytes per slot, 5.36 MiB per validator at this
/// length. The first period's tables are written into genesis.
pub const DEFAULT_KEY_TABLE_SLOTS: u32 = crate::PAPER_EPOCH_SLOTS as u32;

const TABLE_MAGIC: [u8; 8] = *b"AXKEYS02";
/// Size of a key table's header: magic, period, slots per period. The key
/// table account of a validator that joined after genesis is just this.
pub const TABLE_HEADER_LEN: usize = 8 + 8 + 4;

/// A key table header with no table behind it: the data of the cluster's
/// key config account (see [`config_address`]). It carries the key period
/// length; the period field is all ones ("no table here").
pub fn table_header(period_slots: u32) -> [u8; TABLE_HEADER_LEN] {
    let mut header = [0u8; TABLE_HEADER_LEN];
    header[..8].copy_from_slice(&TABLE_MAGIC);
    header[8..16].copy_from_slice(&u64::MAX.to_le_bytes());
    header[16..].copy_from_slice(&period_slots.to_le_bytes());
    header
}

/// Address of the cluster's key config account: a 20-byte account, there
/// from genesis and owned by the key registry program, that holds the key
/// period length (the data is [`table_header`]). Programs and tools read
/// the period length from here; a validator's own key table account can be
/// megabytes large and is not something a transaction should have to load.
pub fn config_address() -> [u8; 32] {
    tagged_hash(b"agave-ax-key-config-v1", &[])
}

/// The key period length in the key config account or in a key table
/// account, if the data is one.
pub fn table_header_slots(data: &[u8]) -> Option<u32> {
    if data.len() < TABLE_HEADER_LEN || data[..8] != TABLE_MAGIC {
        return None;
    }
    Some(u32::from_le_bytes(data[16..20].try_into().unwrap())).filter(|slots| *slots > 0)
}

fn tagged_hash(tag: &[u8], data: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(tag);
    hasher.update(data);
    hasher.finalize().into()
}

/// Derives a validator's Ax seed from secret bytes only it can produce.
/// A validator derives its Ax seed from its authorized voter key's
/// signature over this message (see [`seed_from_secret`]).
pub const SEED_DERIVE_MESSAGE: &[u8] = b"agave-ax-vote-seed-v1";

pub fn seed_from_secret(secret: &[u8]) -> [u8; 32] {
    tagged_hash(b"agave-ax-seed-v1", secret)
}

/// Size of the vote account field that upstream uses for a compressed BLS
/// public key.
pub const VOTER_KEY_ID_LEN: usize = 48;

/// What this fork writes into the vote account field that upstream uses for
/// the authorized voter's BLS public key: a tag computed from the vote
/// account address. It is not a key and proves nothing; it marks the account
/// as voting with hash-based (Ax) keys, which is what the validator-set
/// rules ask the field for. Votes are verified with the account's Ax key
/// table and key roots.
///
/// The first byte is zero. A compressed BLS12-381 public key always has its
/// top bit set, so a tag can never be read as one.
pub fn voter_key_id(vote_account: &[u8; 32]) -> [u8; VOTER_KEY_ID_LEN] {
    let mut id = [0u8; VOTER_KEY_ID_LEN];
    id[1..33].copy_from_slice(&tagged_hash(b"agave-voter-key-id-v1", vote_account));
    id
}

/// The key registry program (`AxKeys1111111111111111111111111111111111111`),
/// owner of every validator's key accounts.
pub const KEY_REGISTRY_PROGRAM_ID: [u8; 32] = [
    2, 140, 199, 151, 101, 101, 217, 45, 135, 180, 203, 71, 242, 209, 141, 253, 14, 2, 133, 206, 178, 126, 135, 210, 242, 255, 39, 192, 0, 0, 0, 0,
];

/// Seeds of a validator's two key accounts; see [`seeded_address`].
pub const KEY_TABLE_SEED: &str = "ax-key-table";
pub const KEY_ROOTS_SEED: &str = "ax-key-roots";

/// Address of the account "`seed` of `vote_account`" owned by the key
/// registry program: SHA-256(vote account | seed | program id). This is the
/// system program's address-with-seed rule, so a validator that was not in
/// genesis can create its key accounts with an ordinary "create account
/// with seed" instruction signed by its vote account key; nobody else can
/// create an account at that address.
pub fn seeded_address(vote_account: &[u8; 32], seed: &str) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(vote_account);
    hasher.update(seed.as_bytes());
    hasher.update(KEY_REGISTRY_PROGRAM_ID);
    hasher.finalize().into()
}

/// Address of the account that holds a validator's key table (for a
/// validator from genesis: the whole first-period table; for one that
/// joined later: only the header, which carries the key period length).
pub fn key_table_address(validator: &[u8; 32]) -> [u8; 32] {
    seeded_address(validator, KEY_TABLE_SEED)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VoteKind {
    Notarize,
    NotarizeFallback,
    Genesis,
    Skip,
    SkipFallback,
    Finalize,
    /// Approval messages (white paper section 5.4).
    NotarizeApproval,
    NotarizeFallbackApproval,
    SkipApproval,
}

impl VoteKind {
    /// Messages with no payload beyond their type and slot.
    pub fn is_zero_bit(self) -> bool {
        matches!(
            self,
            Self::Skip | Self::SkipFallback | Self::Finalize | Self::SkipApproval
        )
    }

    /// The one-time key indices this kind of vote may use.
    pub fn key_indices(self) -> RangeInclusive<u8> {
        match self {
            Self::Notarize => KEY_NOTARIZE..=KEY_NOTARIZE,
            Self::NotarizeFallback => KEY_NOTARIZE_FALLBACK_FIRST..=KEY_NOTARIZE_FALLBACK_LAST,
            Self::Genesis => KEY_GENESIS..=KEY_GENESIS,
            Self::Skip => KEY_SKIP..=KEY_SKIP,
            Self::SkipFallback => KEY_SKIP_FALLBACK..=KEY_SKIP_FALLBACK,
            Self::Finalize => KEY_FINALIZE..=KEY_FINALIZE,
            Self::NotarizeApproval => KEY_NOTARIZE_APPROVAL..=KEY_NOTARIZE_APPROVAL,
            Self::NotarizeFallbackApproval => {
                KEY_NOTARIZE_FALLBACK_APPROVAL_FIRST..=KEY_NOTARIZE_FALLBACK_APPROVAL_LAST
            }
            Self::SkipApproval => KEY_SKIP_APPROVAL..=KEY_SKIP_APPROVAL,
        }
    }

    /// Length of the proof attached to a vote: key index plus signature.
    pub fn proof_len(self) -> usize {
        1 + if self.is_zero_bit() { HASH_LEN } else { SIGNATURE_LEN }
    }
}

pub(crate) fn tweak(validator: &[u8; 32], period: u64, slot_index: u32, key_index: u8) -> KeyTweak {
    KeyTweak::new(validator, period, slot_index, key_index)
}

fn public_value(
    seed: &[u8; 32],
    validator: &[u8; 32],
    period: u64,
    slot_index: u32,
    key_index: u8,
) -> Hash24 {
    let tweak = tweak(validator, period, slot_index, key_index);
    if usize::from(key_index) < FULL_KEYS_PER_SLOT {
        public_key(seed, &tweak)
    } else {
        zero_bit_commitment(&tweak, &zero_bit_secret(seed, &tweak))
    }
}

/// One validator's one-time public values for one key period: period `p`
/// covers slots `p * slots .. (p + 1) * slots`. This is what the paper has
/// validators "exchange and cache in advance".
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyTable {
    period: u64,
    slots: u32,
    keys: Vec<u8>,
}

impl KeyTable {
    pub fn generate(seed: &[u8; 32], validator: &[u8; 32], period: u64, slots: u32) -> Self {
        let keys = (0..slots as usize * KEYS_PER_SLOT)
            .into_par_iter()
            .flat_map_iter(|i| {
                public_value(
                    seed,
                    validator,
                    period,
                    (i / KEYS_PER_SLOT) as u32,
                    (i % KEYS_PER_SLOT) as u8,
                )
            })
            .collect();
        Self {
            period,
            slots,
            keys,
        }
    }

    /// Builds a table from raw public values, e.g. ones received in pieces.
    pub(crate) fn from_parts(period: u64, slots: u32, keys: Vec<u8>) -> Option<Self> {
        (keys.len() == slots as usize * KEYS_PER_SLOT * HASH_LEN).then_some(Self {
            period,
            slots,
            keys,
        })
    }

    pub fn period(&self) -> u64 {
        self.period
    }

    pub fn first_slot(&self) -> u64 {
        self.period * u64::from(self.slots)
    }

    pub fn slots(&self) -> u32 {
        self.slots
    }

    /// The raw public values, 24 bytes each, 13 per slot.
    pub(crate) fn key_bytes(&self) -> &[u8] {
        &self.keys
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(TABLE_HEADER_LEN + self.keys.len());
        out.extend_from_slice(&TABLE_MAGIC);
        out.extend_from_slice(&self.period.to_le_bytes());
        out.extend_from_slice(&self.slots.to_le_bytes());
        out.extend_from_slice(&self.keys);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < TABLE_HEADER_LEN || bytes[..8] != TABLE_MAGIC {
            return None;
        }
        let period = u64::from_le_bytes(bytes[8..16].try_into().ok()?);
        let slots = u32::from_le_bytes(bytes[16..20].try_into().ok()?);
        if slots == 0 {
            return None;
        }
        Self::from_parts(period, slots, bytes[TABLE_HEADER_LEN..].to_vec())
    }

    fn slot_index(&self, slot: u64) -> Option<u32> {
        let index = slot.checked_sub(self.first_slot())?;
        (index < u64::from(self.slots)).then_some(index as u32)
    }

    pub(crate) fn key(&self, slot_index: u32, key_index: u8) -> Hash24 {
        let start = (slot_index as usize * KEYS_PER_SLOT + usize::from(key_index)) * HASH_LEN;
        self.keys[start..start + HASH_LEN].try_into().unwrap()
    }

    /// Checks the proof attached to a vote of `kind` for `slot` over `message`.
    pub fn verify_vote(
        &self,
        validator: &[u8; 32],
        kind: VoteKind,
        slot: u64,
        message: &[u8],
        proof: &[u8],
    ) -> bool {
        let Some(slot_index) = self.slot_index(slot) else {
            return false;
        };
        let Some((&key_index, signature)) = proof.split_first() else {
            return false;
        };
        if !kind.key_indices().contains(&key_index) || proof.len() != kind.proof_len() {
            return false;
        }
        let expected = self.key(slot_index, key_index);
        let tweak = tweak(validator, self.period, slot_index, key_index);
        if kind.is_zero_bit() {
            let revealed: Hash24 = signature.try_into().unwrap();
            verify_zero_bit(&expected, &tweak, &revealed)
        } else {
            let signature: &Signature = signature.try_into().unwrap();
            verify(&expected, &tweak, message, signature)
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignError {
    /// The validator has no key table registered, so nobody could check
    /// its signatures.
    NotRegistered,
    /// The one-time key for this vote already signed a different message.
    /// Signing again would leak key material, so the vote is refused.
    KeyAlreadyUsed,
    /// The use of the key could not be written to the signer's journal.
    /// Nothing is signed that is not on disk first.
    JournalFailed,
}

/// The signer's record of used one-time keys on disk, so that a restart
/// does not forget them. A one-time key that signs two different messages
/// gives away enough of its secret to forge others, which is worse than a
/// double vote; the node's vote history is the first guard against that and
/// this journal is the second, for when that history is lost.
///
/// Layout: `"AXUSED01"`, floor slot (8 bytes, little endian), then one
/// 33-byte record per used key: slot (8), key index (1), message digest
/// (24). A record is appended and flushed to disk before its signature is
/// handed out. Nothing is ever signed for a slot below the floor, which
/// stands for all the records that were dropped to keep the file small.
struct Journal {
    file: std::fs::File,
    path: std::path::PathBuf,
}

const JOURNAL_MAGIC: &[u8; 8] = b"AXUSED01";
const JOURNAL_RECORD_LEN: usize = 8 + 1 + HASH_LEN;
/// In-memory records kept before old ones are dropped behind the floor.
const MAX_USED_RECORDS: usize = 8_192;
/// How far behind the newest slot the floor is set when records are dropped.
const USED_HORIZON_SLOTS: u64 = 1_024;

impl Journal {
    fn record(slot: u64, key_index: u8, digest: &Hash24) -> [u8; JOURNAL_RECORD_LEN] {
        let mut record = [0u8; JOURNAL_RECORD_LEN];
        record[..8].copy_from_slice(&slot.to_le_bytes());
        record[8] = key_index;
        record[9..].copy_from_slice(digest);
        record
    }

    /// Opens or creates the journal and returns what it holds.
    fn open(path: &std::path::Path) -> std::io::Result<(Self, u64, HashMap<(u64, u8), Hash24>)> {
        use std::io::{Read, Seek, SeekFrom, Write};
        let mut file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path)?;
        let mut data = Vec::new();
        file.read_to_end(&mut data)?;
        let mut used = HashMap::new();
        let mut floor = 0u64;
        if data.is_empty() {
            file.write_all(JOURNAL_MAGIC)?;
            file.write_all(&floor.to_le_bytes())?;
            file.sync_all()?;
        } else {
            if data.len() < 16 || &data[..8] != JOURNAL_MAGIC {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "not a used-key journal",
                ));
            }
            floor = u64::from_le_bytes(data[8..16].try_into().unwrap());
            let records = &data[16..];
            // A record cut short by a crash was never followed by a
            // signature leaving this process: drop it.
            let whole = records.len() / JOURNAL_RECORD_LEN * JOURNAL_RECORD_LEN;
            for record in records[..whole].chunks_exact(JOURNAL_RECORD_LEN) {
                let slot = u64::from_le_bytes(record[..8].try_into().unwrap());
                used.insert((slot, record[8]), record[9..].try_into().unwrap());
            }
            file.set_len((16 + whole) as u64)?;
            file.seek(SeekFrom::End(0))?;
        }
        let journal = Self { file, path: path.to_path_buf() };
        Ok((journal, floor, used))
    }

    fn append(&mut self, slot: u64, key_index: u8, digest: &Hash24) -> std::io::Result<()> {
        use std::io::Write;
        self.file.write_all(&Self::record(slot, key_index, digest))?;
        self.file.sync_data()
    }

    /// Replaces the file by one holding `floor` and `used` only.
    fn rewrite(&mut self, floor: u64, used: &HashMap<(u64, u8), Hash24>) -> std::io::Result<()> {
        use std::io::{Seek, SeekFrom, Write};
        let temporary = self.path.with_extension("tmp");
        let mut data = Vec::with_capacity(16 + used.len() * JOURNAL_RECORD_LEN);
        data.extend_from_slice(JOURNAL_MAGIC);
        data.extend_from_slice(&floor.to_le_bytes());
        for ((slot, key_index), digest) in used {
            data.extend_from_slice(&Self::record(*slot, *key_index, digest));
        }
        let mut file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&temporary)?;
        file.write_all(&data)?;
        file.sync_all()?;
        std::fs::rename(&temporary, &self.path)?;
        file.seek(SeekFrom::End(0))?;
        self.file = file;
        Ok(())
    }
}

/// Signs a validator's votes, one one-time key per message. Keys for every
/// period derive from the same seed, so the signer never runs out.
pub struct VoteSigner {
    pub(crate) seed: [u8; 32],
    pub(crate) validator: [u8; 32],
    pub(crate) period_slots: u32,
    /// (slot, key index) -> digest of the message that key signed.
    used: Mutex<HashMap<(u64, u8), Hash24>>,
    /// Nothing is signed for a slot below this: the records of those slots
    /// were dropped.
    floor: std::sync::atomic::AtomicU64,
    /// The same record on disk; see [`Journal`].
    journal: Mutex<Option<Journal>>,
    /// The table being handed to other validators; see [`crate::rotation`].
    pub(crate) outgoing: Mutex<Option<crate::rotation::Outgoing>>,
    pub(crate) future_roots: Mutex<crate::rotation::FutureRoots>,
    pub(crate) current: Mutex<crate::rotation::CurrentTable>,
    /// Re-sending of the current period's table: (period, next chunk, last
    /// slot chunks were handed out for).
    pub(crate) resend: Mutex<(u64, u32, Option<u64>)>,
}

impl VoteSigner {
    /// `period_slots` is a cluster-wide constant fixed at genesis.
    pub fn new(seed: [u8; 32], validator: [u8; 32], period_slots: u32) -> Self {
        assert!(period_slots > 0);
        Self {
            seed,
            validator,
            period_slots,
            used: Mutex::new(HashMap::new()),
            floor: std::sync::atomic::AtomicU64::new(0),
            journal: Mutex::new(None),
            outgoing: Mutex::new(None),
            future_roots: Mutex::new(Default::default()),
            current: Mutex::new(None),
            resend: Mutex::new((0, 0, None)),
        }
    }

    /// Keeps the record of used one-time keys in the file at `path` from
    /// now on, and takes over what the file already holds (the keys a
    /// previous run of this validator used). Returns how many used keys
    /// were read. Call before the first vote.
    pub fn open_journal(&self, path: &std::path::Path) -> std::io::Result<usize> {
        let (mut journal, floor, on_disk) = Journal::open(path)?;
        let mut used = self.used.lock().unwrap();
        let read = on_disk.len();
        // Keys this run used before the journal was opened go to disk too.
        let unsaved: Vec<_> = used
            .iter()
            .filter(|(key, _)| !on_disk.contains_key(*key))
            .map(|(key, digest)| (*key, *digest))
            .collect();
        for ((slot, key_index), digest) in unsaved {
            journal.append(slot, key_index, &digest)?;
        }
        for (key, digest) in on_disk {
            used.entry(key).or_insert(digest);
        }
        self.floor.fetch_max(floor, std::sync::atomic::Ordering::Relaxed);
        *self.journal.lock().unwrap() = Some(journal);
        Ok(read)
    }

    /// The slot below which this signer signs nothing.
    pub fn floor(&self) -> u64 {
        self.floor.load(std::sync::atomic::Ordering::Relaxed)
    }

    pub fn period_slots(&self) -> u32 {
        self.period_slots
    }

    /// The key period `slot` falls in.
    pub fn period_of(&self, slot: u64) -> u64 {
        slot / u64::from(self.period_slots)
    }

    /// This validator's public key table for `period`.
    pub fn key_table(&self, period: u64) -> KeyTable {
        KeyTable::generate(&self.seed, &self.validator, period, self.period_slots)
    }

    /// Produces the proof to attach to a vote: key index plus signature.
    /// Signing the same message again returns the same proof.
    pub fn sign_vote(&self, kind: VoteKind, slot: u64, message: &[u8]) -> Result<Vec<u8>, SignError> {
        let period = self.period_of(slot);
        let slot_index = (slot % u64::from(self.period_slots)) as u32;

        if kind.is_zero_bit() {
            let key_index = *kind.key_indices().start();
            let tweak = tweak(&self.validator, period, slot_index, key_index);
            let mut proof = Vec::with_capacity(kind.proof_len());
            proof.push(key_index);
            proof.extend_from_slice(&zero_bit_secret(&self.seed, &tweak));
            return Ok(proof);
        }

        let digest = message_digest(message);
        let key_index = {
            let mut used = self.used.lock().unwrap();
            // The records of slots below the floor are gone, so whether a
            // key there was used cannot be told any more.
            if slot < self.floor() {
                return Err(SignError::KeyAlreadyUsed);
            }
            let chosen = kind.key_indices().find(|key_index| {
                used.get(&(slot, *key_index))
                    .is_none_or(|signed| *signed == digest)
            });
            let key_index = chosen.ok_or(SignError::KeyAlreadyUsed)?;
            let mut journal = self.journal.lock().unwrap();
            if used.insert((slot, key_index), digest).is_none() {
                // On disk before the signature exists.
                if let Some(journal) = journal.as_mut() {
                    if journal.append(slot, key_index, &digest).is_err() {
                        used.remove(&(slot, key_index));
                        return Err(SignError::JournalFailed);
                    }
                }
            }
            if used.len() > MAX_USED_RECORDS {
                let newest = used.keys().map(|(used_slot, _)| *used_slot).max().unwrap_or(slot);
                let horizon = newest.saturating_sub(USED_HORIZON_SLOTS);
                if let Some(journal) = journal.as_mut() {
                    let kept: HashMap<_, _> = used
                        .iter()
                        .filter(|((used_slot, _), _)| *used_slot >= horizon)
                        .map(|(key, digest)| (*key, *digest))
                        .collect();
                    // The floor reaches the disk before the records leave
                    // memory; if it cannot, they stay.
                    if journal.rewrite(horizon, &kept).is_ok() {
                        self.floor.fetch_max(horizon, std::sync::atomic::Ordering::Relaxed);
                        *used = kept;
                    }
                } else {
                    self.floor.fetch_max(horizon, std::sync::atomic::Ordering::Relaxed);
                    used.retain(|(used_slot, _), _| *used_slot >= horizon);
                }
            }
            key_index
        };
        let (signature, _) = sign(
            &self.seed,
            &tweak(&self.validator, period, slot_index, key_index),
            message,
        );
        let mut proof = Vec::with_capacity(kind.proof_len());
        proof.push(key_index);
        proof.extend_from_slice(&signature);
        Ok(proof)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SEED: [u8; 32] = [11; 32];
    const VALIDATOR: [u8; 32] = [22; 32];

    fn setup() -> (VoteSigner, KeyTable) {
        let signer = VoteSigner::new(SEED, VALIDATOR, 64);
        let table = signer.key_table(0);
        (signer, table)
    }

    #[test]
    fn every_vote_kind_signs_and_verifies() {
        let (_, table) = setup();
        for kind in [
            VoteKind::Notarize,
            VoteKind::NotarizeFallback,
            VoteKind::Genesis,
            VoteKind::Skip,
            VoteKind::SkipFallback,
            VoteKind::Finalize,
            VoteKind::NotarizeApproval,
            VoteKind::NotarizeFallbackApproval,
            VoteKind::SkipApproval,
        ] {
            // Genesis votes and notarization approvals share a key and never
            // occur in the same slot, so give each kind its own slot here.
            let signer = VoteSigner::new(SEED, VALIDATOR, 64);
            let proof = signer.sign_vote(kind, 7, b"payload").unwrap();
            assert_eq!(proof.len(), kind.proof_len());
            assert!(table.verify_vote(&VALIDATOR, kind, 7, b"payload", &proof));
            // Not valid for another slot, another validator, or (if signed) another payload.
            assert!(!table.verify_vote(&VALIDATOR, kind, 8, b"payload", &proof));
            assert!(!table.verify_vote(&[23; 32], kind, 7, b"payload", &proof));
            if !kind.is_zero_bit() {
                assert!(!table.verify_vote(&VALIDATOR, kind, 7, b"other", &proof));
            }
        }
        assert_eq!(VoteKind::Notarize.proof_len(), 953);
        assert_eq!(VoteKind::Skip.proof_len(), 25);
    }

    #[test]
    fn a_proof_cannot_be_reused_as_another_kind_of_vote() {
        let (signer, table) = setup();
        let skip = signer.sign_vote(VoteKind::Skip, 3, b"").unwrap();
        assert!(!table.verify_vote(&VALIDATOR, VoteKind::Finalize, 3, b"", &skip));
        assert!(!table.verify_vote(&VALIDATOR, VoteKind::SkipFallback, 3, b"", &skip));
        let notarize = signer.sign_vote(VoteKind::Notarize, 3, b"block a").unwrap();
        assert!(!table.verify_vote(&VALIDATOR, VoteKind::NotarizeFallback, 3, b"block a", &notarize));
        // Relabelling the key index does not help either.
        let mut relabelled = notarize.clone();
        relabelled[0] = KEY_NOTARIZE_FALLBACK_FIRST;
        assert!(!table.verify_vote(&VALIDATOR, VoteKind::NotarizeFallback, 3, b"block a", &relabelled));
    }

    #[test]
    fn a_one_time_key_never_signs_two_messages() {
        let (signer, table) = setup();
        let first = signer.sign_vote(VoteKind::Notarize, 5, b"block a").unwrap();
        // Same vote again: same proof, no new key material revealed.
        assert_eq!(signer.sign_vote(VoteKind::Notarize, 5, b"block a").unwrap(), first);
        // A conflicting notarization in the same slot is refused.
        assert_eq!(
            signer.sign_vote(VoteKind::Notarize, 5, b"block b"),
            Err(SignError::KeyAlreadyUsed)
        );
        // Three distinct fallback blocks get three keys; a fourth is refused.
        for block in [b"block x", b"block y", b"block z"] {
            let proof = signer.sign_vote(VoteKind::NotarizeFallback, 5, block).unwrap();
            assert!(table.verify_vote(&VALIDATOR, VoteKind::NotarizeFallback, 5, block, &proof));
        }
        assert_eq!(
            signer.sign_vote(VoteKind::NotarizeFallback, 5, b"block w"),
            Err(SignError::KeyAlreadyUsed)
        );
    }

    #[test]
    fn used_keys_survive_a_restart() {
        let path = std::env::temp_dir().join(format!(
            "ax-used-keys-test-{}-{:?}.bin",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_file(&path);
        let block_a = [1u8; 40];
        let block_b = [2u8; 40];
        let first_proof = {
            let (signer, _) = setup();
            // A vote cast before the journal is opened is saved on opening.
            signer.sign_vote(VoteKind::Notarize, 4, &block_a).unwrap();
            assert_eq!(signer.open_journal(&path).unwrap(), 0);
            let proof = signer.sign_vote(VoteKind::Notarize, 5, &block_a).unwrap();
            // Zero-bit votes use no one-time key and leave no record.
            signer.sign_vote(VoteKind::Skip, 5, b"skip").unwrap();
            proof
        };
        assert_eq!(
            std::fs::metadata(&path).unwrap().len() as usize,
            16 + 2 * JOURNAL_RECORD_LEN
        );

        // "Restart": a new signer from the same seed has an empty memory.
        let (forgetful, _) = setup();
        assert!(forgetful.sign_vote(VoteKind::Notarize, 5, &block_b).is_ok());
        // With the journal it refuses the second message for either slot,
        // and still gives the same proof for the same message.
        let (signer, _) = setup();
        assert_eq!(signer.open_journal(&path).unwrap(), 2);
        assert_eq!(
            signer.sign_vote(VoteKind::Notarize, 5, &block_b),
            Err(SignError::KeyAlreadyUsed)
        );
        assert_eq!(
            signer.sign_vote(VoteKind::Notarize, 4, &block_b),
            Err(SignError::KeyAlreadyUsed)
        );
        assert_eq!(signer.sign_vote(VoteKind::Notarize, 5, &block_a).unwrap(), first_proof);
        // Signing the same message again adds no record.
        assert_eq!(
            std::fs::metadata(&path).unwrap().len() as usize,
            16 + 2 * JOURNAL_RECORD_LEN
        );
        drop(signer);

        // A record cut short by a crash is dropped; the whole ones stay.
        {
            use std::io::Write;
            let mut file = std::fs::OpenOptions::new().append(true).open(&path).unwrap();
            file.write_all(&[7u8; JOURNAL_RECORD_LEN - 5]).unwrap();
        }
        let (signer, _) = setup();
        assert_eq!(signer.open_journal(&path).unwrap(), 2);
        assert_eq!(
            std::fs::metadata(&path).unwrap().len() as usize,
            16 + 2 * JOURNAL_RECORD_LEN
        );

        // Many slots later the old records are dropped behind a floor, on
        // disk first, and nothing below the floor is signed any more.
        let mut slot = 100u64;
        while signer.floor() == 0 {
            let mut message = [0u8; 40];
            message[..8].copy_from_slice(&slot.to_le_bytes());
            signer.sign_vote(VoteKind::Notarize, slot, &message).unwrap();
            slot += 1;
        }
        let floor = signer.floor();
        assert!(floor > 5 && floor < slot);
        assert_eq!(
            signer.sign_vote(VoteKind::Notarize, floor - 1, &block_a),
            Err(SignError::KeyAlreadyUsed)
        );
        assert!((std::fs::metadata(&path).unwrap().len() as usize) < 16 + 2_000 * JOURNAL_RECORD_LEN);
        drop(signer);
        let (signer, _) = setup();
        assert!(signer.open_journal(&path).unwrap() > 0);
        assert_eq!(signer.floor(), floor);
        assert_eq!(
            signer.sign_vote(VoteKind::Notarize, 5, &block_a),
            Err(SignError::KeyAlreadyUsed)
        );
        // A file that is not a journal is refused, not overwritten.
        std::fs::write(&path, b"something else entirely").unwrap();
        let (signer, _) = setup();
        assert!(signer.open_journal(&path).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), b"something else entirely");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn approvals_have_their_own_keys() {
        let (signer, table) = setup();
        // A vote's proof is not an approval and the other way round.
        let vote = signer.sign_vote(VoteKind::Notarize, 9, b"block").unwrap();
        let approval = signer.sign_vote(VoteKind::NotarizeApproval, 9, b"block").unwrap();
        assert_ne!(vote[0], approval[0]);
        assert!(!table.verify_vote(&VALIDATOR, VoteKind::NotarizeApproval, 9, b"block", &vote));
        assert!(!table.verify_vote(&VALIDATOR, VoteKind::Notarize, 9, b"block", &approval));
        let skip = signer.sign_vote(VoteKind::Skip, 9, b"").unwrap();
        assert!(!table.verify_vote(&VALIDATOR, VoteKind::SkipApproval, 9, b"", &skip));

        // Four notarization-fallback approvals per slot, then no more.
        for block in [b"a", b"b", b"c", b"d"] {
            let proof = signer
                .sign_vote(VoteKind::NotarizeFallbackApproval, 9, block)
                .unwrap();
            assert!(table.verify_vote(&VALIDATOR, VoteKind::NotarizeFallbackApproval, 9, block, &proof));
        }
        assert_eq!(
            signer.sign_vote(VoteKind::NotarizeFallbackApproval, 9, b"e"),
            Err(SignError::KeyAlreadyUsed)
        );
    }

    #[test]
    fn each_period_has_its_own_table() {
        let (signer, period_0) = setup();
        let period_1 = signer.key_table(1);
        assert_eq!((period_1.period(), period_1.first_slot()), (1, 64));
        for kind in [VoteKind::Skip, VoteKind::Notarize] {
            // Slot 63 is the last of period 0, slot 64 the first of period 1.
            let last = signer.sign_vote(kind, 63, b"m").unwrap();
            let first = signer.sign_vote(kind, 64, b"m").unwrap();
            assert!(period_0.verify_vote(&VALIDATOR, kind, 63, b"m", &last));
            assert!(period_1.verify_vote(&VALIDATOR, kind, 64, b"m", &first));
            // A table only speaks for its own slots.
            assert!(!period_0.verify_vote(&VALIDATOR, kind, 64, b"m", &first));
            assert!(!period_1.verify_vote(&VALIDATOR, kind, 63, b"m", &last));
            // The same position in another period uses different keys.
            assert!(!period_1.verify_vote(&VALIDATOR, kind, 127, b"m", &last));
        }
    }

    #[test]
    fn table_round_trips_through_bytes() {
        let (_, table) = setup();
        let bytes = table.to_bytes();
        assert_eq!(bytes.len(), 20 + 64 * KEYS_PER_SLOT * HASH_LEN);
        assert_eq!(KeyTable::from_bytes(&bytes), Some(table));
        assert_eq!(KeyTable::from_bytes(&bytes[..bytes.len() - 1]), None);
        assert_eq!(KeyTable::from_bytes(b"not a table"), None);
    }

    #[test]
    fn malformed_proofs_are_rejected() {
        let (signer, table) = setup();
        let proof = signer.sign_vote(VoteKind::Notarize, 1, b"m").unwrap();
        assert!(!table.verify_vote(&VALIDATOR, VoteKind::Notarize, 1, b"m", &[]));
        assert!(!table.verify_vote(&VALIDATOR, VoteKind::Notarize, 1, b"m", &proof[..proof.len() - 1]));
        let mut flipped = proof.clone();
        flipped[500] ^= 1;
        assert!(!table.verify_vote(&VALIDATOR, VoteKind::Notarize, 1, b"m", &flipped));
    }
}
