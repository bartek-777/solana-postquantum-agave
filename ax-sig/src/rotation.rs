//! Key rotation for Ax vote keys.
//!
//! A validator's one-time keys are grouped into periods (see
//! [`crate::votes`]); the paper calls them epochs. As in the Alpenglow white
//! paper (v1.2, section 5.2), for every period after the first a validator
//!
//! 1. commits the Merkle **root** of the period's key table on chain before
//!    the period starts, and
//! 2. sends the table itself to every other validator in advance, here in
//!    small **chunks** that each carry a Merkle path to that root.
//!
//! Other validators take the root from the chain, check every chunk against
//! it, and install the table once it is complete. This module does the
//! hashing and bookkeeping; putting the root on chain is the validator's job
//! (see `solana_runtime::ax_keys`).

use {
    crate::{
        merkle_levels, merkle_parent, merkle_path,
        votes::{KeyTable, VoteKind, VoteSigner},
        Hash24, HASH_LEN, KEYS_PER_SLOT,
    },
    std::{
        collections::BTreeMap,
        sync::{Arc, Mutex},
    },
};

/// Slots whose keys travel in one chunk. Two slots are 26 one-time public
/// values (624 bytes); with a 14-level Merkle path (336 bytes, at the
/// paper's 18,000-slot epoch) that fits one consensus datagram. A chunk is a
/// whole subtree of the key tree, so it can be checked against the root.
pub const CHUNK_SLOTS: usize = 2;
pub const CHUNK_KEYS: usize = CHUNK_SLOTS * KEYS_PER_SLOT;
pub const CHUNK_LEN: usize = CHUNK_KEYS * HASH_LEN;
const SLOT_LEN: usize = KEYS_PER_SLOT * HASH_LEN;

/// One piece of the table for `period`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Chunk {
    pub period: u64,
    pub index: u32,
    pub data: Vec<u8>,
    pub path: Vec<Hash24>,
}

/// How many key periods ahead of the current one a root may be committed.
/// Committing ahead lets a validator that rarely leads a block keep its keys
/// valid: one leader window covers this many periods.
pub const ROOTS_AHEAD: u64 = 4;

/// Roots of tables for periods after the next one, each computed once on a
/// background thread (`None` while that is running).
pub(crate) type FutureRoots = BTreeMap<u64, Arc<Mutex<Option<Hash24>>>>;

/// Generates a table on two threads, so that a validator's other work is
/// not starved while it prepares keys for a later period.
fn generate_in_background(
    seed: &[u8; 32],
    validator: &[u8; 32],
    period: u64,
    period_slots: u32,
) -> KeyTable {
    match rayon::ThreadPoolBuilder::new().num_threads(2).build() {
        Ok(pool) => pool.install(|| KeyTable::generate(seed, validator, period, period_slots)),
        Err(_) => KeyTable::generate(seed, validator, period, period_slots),
    }
}

/// Number of chunks in a table covering `period_slots` slots.
pub fn num_chunks(period_slots: u32) -> u32 {
    (period_slots as usize).div_ceil(CHUNK_SLOTS) as u32
}

/// Merkle path length of a chunk in a table covering `period_slots` slots.
fn chunk_path_len(period_slots: u32) -> usize {
    (period_slots.next_power_of_two().trailing_zeros() as usize).saturating_sub(1)
}

/// The Merkle tree over one slot's 13 one-time public values (padded to 16).
fn slot_levels(slot_keys: &[u8]) -> Vec<Vec<Hash24>> {
    let leaves: Vec<Hash24> = slot_keys
        .chunks_exact(HASH_LEN)
        .map(|key| key.try_into().unwrap())
        .collect();
    merkle_levels(&leaves)
}

/// The node a chunk's keys hash to: the parent of its two slot roots, or
/// the slot root itself in a one-slot table.
fn chunk_node(data: &[u8], period_slots: u32) -> Hash24 {
    let mut roots = data
        .chunks(SLOT_LEN)
        .map(|slot_keys| slot_levels(slot_keys).last().unwrap()[0]);
    let first = roots.next().unwrap_or([0u8; HASH_LEN]);
    if period_slots == 1 {
        return first;
    }
    merkle_parent(&first, &roots.next().unwrap_or([0u8; HASH_LEN]))
}

/// The Merkle tree over a key table, in the shape the white paper commits
/// on chain (see [`crate::EpochPublicKeys`]): one leaf per one-time public
/// value, 16 leaves per slot, slots padded to a power of two. For 18,000
/// slots that is 19 levels. Only the levels from the slot roots up are
/// kept; a slot's own four levels are recomputed when needed.
pub struct KeyTree {
    upper: Vec<Vec<Hash24>>,
}

impl KeyTree {
    pub fn build(table: &KeyTable) -> Self {
        let slot_roots: Vec<Hash24> = table
            .key_bytes()
            .chunks_exact(SLOT_LEN)
            .map(|slot_keys| slot_levels(slot_keys).last().unwrap()[0])
            .collect();
        Self {
            upper: merkle_levels(&slot_roots),
        }
    }

    /// What goes on chain.
    pub fn root(&self) -> Hash24 {
        self.upper.last().unwrap()[0]
    }

    fn chunk_path(&self, index: u32) -> Vec<Hash24> {
        let mut path = merkle_path(&self.upper, index as usize * CHUNK_SLOTS);
        if !path.is_empty() {
            // The chunk carries both slots, so the first sibling is not needed.
            path.remove(0);
        }
        path
    }

    /// The one-time public value for (`slot_index`, `key_index`) and its
    /// Merkle path to the root, for verifiers that do not hold the table;
    /// checked with [`crate::verify_path`].
    pub fn key_proof(&self, table: &KeyTable, slot_index: u32, key_index: u8) -> Option<(Hash24, Vec<Hash24>)> {
        if slot_index >= table.slots() || usize::from(key_index) >= KEYS_PER_SLOT {
            return None;
        }
        let start = slot_index as usize * SLOT_LEN;
        let levels = slot_levels(&table.key_bytes()[start..start + SLOT_LEN]);
        let mut path = merkle_path(&levels, usize::from(key_index));
        path.extend(merkle_path(&self.upper, slot_index as usize));
        Some((table.key(slot_index, key_index), path))
    }
}

/// Merkle root that identifies a table; this is what goes on chain.
pub fn table_root(table: &KeyTable) -> Hash24 {
    KeyTree::build(table).root()
}

/// A generated table with its Merkle tree, ready to be handed out.
pub(crate) struct Prepared {
    table: KeyTable,
    tree: KeyTree,
}

/// The table of the period a validator is signing in, kept so it can prove
/// its own keys to outside verifiers. Filled in by a background thread.
pub(crate) type CurrentTable = Option<(u64, Arc<Mutex<Option<Prepared>>>)>;

/// The table a validator is preparing or handing to the others.
pub(crate) struct Outgoing {
    period: u64,
    /// Filled in by a background thread; generating a table for a long
    /// period takes a noticeable fraction of a second.
    prepared: Arc<Mutex<Option<Prepared>>>,
    next_chunk: u32,
    last_slot: Option<u64>,
}

impl VoteSigner {
    /// Makes sure the table for the period after `slot`'s is being prepared,
    /// and runs `f` on the bookkeeping for it.
    fn with_outgoing<T>(&self, slot: u64, f: impl FnOnce(&mut Outgoing) -> T) -> T {
        let next_period = self.period_of(slot) + 1;
        let mut guard = self.outgoing.lock().unwrap();
        if guard
            .as_ref()
            .is_none_or(|outgoing| outgoing.period != next_period)
        {
            let prepared = Arc::new(Mutex::new(None));
            let (seed, validator, period_slots) = (self.seed, self.validator, self.period_slots);
            let slot_for_result = prepared.clone();
            std::thread::spawn(move || {
                let table = generate_in_background(&seed, &validator, next_period, period_slots);
                let tree = KeyTree::build(&table);
                *slot_for_result.lock().unwrap() = Some(Prepared { table, tree });
            });
            // The table that was being handed out is the one in use now.
            if let Some(previous) = guard.take() {
                *self.current.lock().unwrap() = Some((previous.period, previous.prepared));
            }
            *guard = Some(Outgoing {
                period: next_period,
                prepared,
                next_chunk: 0,
                last_slot: None,
            });
        }
        f(guard.as_mut().unwrap())
    }

    /// The root of this validator's table for the period after `slot`'s, to
    /// be committed on chain. `None` while the table is still being generated.
    pub fn next_root(&self, slot: u64) -> Option<(u64, Hash24)> {
        self.with_outgoing(slot, |outgoing| {
            let prepared = outgoing.prepared.lock().unwrap();
            prepared
                .as_ref()
                .map(|prepared| (outgoing.period, prepared.tree.root()))
        })
    }

    /// The root of this validator's table for `period`, for committing it
    /// on chain more than one period ahead. `None` while it is being
    /// computed; one table is generated at a time and only its root is kept.
    pub fn future_root(&self, period: u64) -> Option<Hash24> {
        let mut roots = self.future_roots.lock().unwrap();
        roots.retain(|known, _| known + 2 * ROOTS_AHEAD >= period);
        if let Some(root) = roots.get(&period) {
            return *root.lock().unwrap();
        }
        if roots.values().any(|root| root.lock().unwrap().is_none()) {
            return None;
        }
        let result = Arc::new(Mutex::new(None));
        roots.insert(period, result.clone());
        let (seed, validator, period_slots) = (self.seed, self.validator, self.period_slots);
        std::thread::spawn(move || {
            let table = generate_in_background(&seed, &validator, period, period_slots);
            *result.lock().unwrap() = Some(table_root(&table));
        });
        None
    }

    /// Hands the signer its own public table for the period it is signing
    /// in, when the caller already has it (the first period's table is an
    /// on-chain account). Saves generating it again for [`Self::key_proof`].
    pub fn install_current_table(&self, table: KeyTable) {
        let tree = KeyTree::build(&table);
        *self.current.lock().unwrap() = Some((
            table.period(),
            Arc::new(Mutex::new(Some(Prepared { table, tree }))),
        ));
    }

    /// This validator's own one-time public value for (`slot`, `key_index`)
    /// with its Merkle path to the on-chain root, for finalization proofs.
    /// `None` while the table for the slot's period is being generated in
    /// the background (the signer derives keys one at a time and does not
    /// otherwise hold a whole table).
    pub fn key_proof(&self, slot: u64, key_index: u8) -> Option<(Hash24, Vec<Hash24>)> {
        let period = self.period_of(slot);
        let slot_index = (slot % u64::from(self.period_slots)) as u32;
        let prepared = {
            let outgoing = self.outgoing.lock().unwrap();
            let mut current = self.current.lock().unwrap();
            if let Some(outgoing) = outgoing.as_ref().filter(|outgoing| outgoing.period == period) {
                outgoing.prepared.clone()
            } else if let Some((_, prepared)) = current.as_ref().filter(|(held, _)| *held == period) {
                prepared.clone()
            } else {
                let prepared = Arc::new(Mutex::new(None));
                let (seed, validator, period_slots) = (self.seed, self.validator, self.period_slots);
                let result = prepared.clone();
                std::thread::spawn(move || {
                    let table = generate_in_background(&seed, &validator, period, period_slots);
                    let tree = KeyTree::build(&table);
                    *result.lock().unwrap() = Some(Prepared { table, tree });
                });
                *current = Some((period, prepared.clone()));
                prepared
            }
        };
        let prepared = prepared.lock().unwrap();
        let prepared = prepared.as_ref()?;
        prepared.tree.key_proof(&prepared.table, slot_index, key_index)
    }

    /// Up to `max_chunks` chunks of the next period's table to broadcast at
    /// `slot`, cycling through the table again and again. Returns nothing if
    /// already called for this slot or a later one, or while the table is
    /// still being generated.
    pub fn distribution(&self, slot: u64, max_chunks: usize) -> Vec<Chunk> {
        let total = num_chunks(self.period_slots);
        self.with_outgoing(slot, |outgoing| {
            let prepared = outgoing.prepared.clone();
            let prepared = prepared.lock().unwrap();
            let Some(prepared) = prepared.as_ref() else {
                return Vec::new();
            };
            if outgoing.last_slot.is_some_and(|last| slot <= last) {
                return Vec::new();
            }
            outgoing.last_slot = Some(slot);
            (0..max_chunks.min(total as usize))
                .map(|_| {
                    let index = outgoing.next_chunk;
                    outgoing.next_chunk = (index + 1) % total;
                    let start = index as usize * CHUNK_LEN;
                    let bytes = prepared.table.key_bytes();
                    Chunk {
                        period: outgoing.period,
                        index,
                        data: bytes[start..bytes.len().min(start + CHUNK_LEN)].to_vec(),
                        path: prepared.tree.chunk_path(index),
                    }
                })
                .collect()
        })
    }
}

impl VoteSigner {
    /// Up to `max_chunks` chunks of the table for `slot`'s own key period,
    /// cycling like [`Self::distribution`] does for the next period's. A
    /// node that connected after that table was handed out (a late joiner,
    /// or an observer that validators reached late) completes it from
    /// these. Nothing is sent in the first period, whose table is on chain,
    /// or while this signer does not hold the table.
    pub fn current_distribution(&self, slot: u64, max_chunks: usize) -> Vec<Chunk> {
        let period = self.period_of(slot);
        if period == 0 {
            return Vec::new();
        }
        let Some(prepared) = self
            .current
            .lock()
            .unwrap()
            .as_ref()
            .filter(|(held, _)| *held == period)
            .map(|(_, prepared)| prepared.clone())
        else {
            return Vec::new();
        };
        let prepared = prepared.lock().unwrap();
        let Some(prepared) = prepared.as_ref() else {
            return Vec::new();
        };
        let total = num_chunks(self.period_slots);
        let mut resend = self.resend.lock().unwrap();
        if resend.0 != period {
            *resend = (period, 0, None);
        }
        if resend.2.is_some_and(|last| slot <= last) {
            return Vec::new();
        }
        resend.2 = Some(slot);
        (0..max_chunks.min(total as usize))
            .map(|_| {
                let index = resend.1;
                resend.1 = (index + 1) % total;
                let start = index as usize * CHUNK_LEN;
                let bytes = prepared.table.key_bytes();
                Chunk {
                    period,
                    index,
                    data: bytes[start..bytes.len().min(start + CHUNK_LEN)].to_vec(),
                    path: prepared.tree.chunk_path(index),
                }
            })
            .collect()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RotationError {
    /// A chunk arrived for a period whose root is not known yet.
    UnknownRoot,
    /// The chunk's index, length or Merkle path is wrong.
    BadChunk,
}

/// Tables a peer may be collecting at once.
const MAX_TABLES_IN_FLIGHT: usize = 3;

struct Incoming {
    period: u64,
    root: Hash24,
    chunks: Vec<Option<Vec<u8>>>,
    missing: u32,
}

/// What one validator knows about another validator's Ax keys.
pub struct PeerKeys {
    validator: [u8; 32],
    period_slots: u32,
    tables: BTreeMap<u64, Arc<KeyTable>>,
    /// Merkle trees of the tables, built the first time a key has to be
    /// proven to an outside verifier.
    trees: BTreeMap<u64, KeyTree>,
    /// Tables being collected, by period: the next one, and the current one
    /// if this node did not get it in time.
    incoming: BTreeMap<u64, Incoming>,
}

impl PeerKeys {
    /// Starts from a table obtained from a trusted place (genesis).
    pub fn new(validator: [u8; 32], table: KeyTable) -> Self {
        Self {
            validator,
            period_slots: table.slots(),
            tables: BTreeMap::from([(table.period(), Arc::new(table))]),
            trees: BTreeMap::new(),
            incoming: BTreeMap::new(),
        }
    }

    pub fn period_slots(&self) -> u32 {
        self.period_slots
    }

    /// For a validator that joined after genesis: no table to start from.
    /// Its tables arrive in chunks, each checked against a root the
    /// validator committed on chain.
    pub fn without_table(validator: [u8; 32], period_slots: u32) -> Self {
        Self {
            validator,
            period_slots,
            tables: BTreeMap::new(),
            trees: BTreeMap::new(),
            incoming: BTreeMap::new(),
        }
    }

    /// The newest period a complete table is held for (0 if none is).
    pub fn latest_period(&self) -> u64 {
        self.tables.keys().next_back().copied().unwrap_or(0)
    }

    pub fn has_period(&self, period: u64) -> bool {
        self.tables.contains_key(&period)
    }

    /// True if chunks for `period` can be checked: its root is known and its
    /// table is not complete yet.
    pub fn is_collecting(&self, period: u64) -> bool {
        self.incoming.contains_key(&period)
    }

    /// Checks the Ax proof on a vote, using the table for the vote's period.
    pub fn verify_vote(&self, kind: VoteKind, slot: u64, message: &[u8], proof: &[u8]) -> bool {
        self.tables
            .get(&(slot / u64::from(self.period_slots)))
            .is_some_and(|table| table.verify_vote(&self.validator, kind, slot, message, proof))
    }

    /// The peer's one-time public value for (`slot`, `key_index`) and its
    /// Merkle path to the root the peer committed on chain.
    pub fn key_proof(&mut self, slot: u64, key_index: u8) -> Option<(Hash24, Vec<Hash24>)> {
        let period = slot / u64::from(self.period_slots);
        let slot_index = (slot % u64::from(self.period_slots)) as u32;
        let table = self.tables.get(&period)?;
        self.trees
            .entry(period)
            .or_insert_with(|| KeyTree::build(table))
            .key_proof(table, slot_index, key_index)
    }

    /// Starts collecting the table for `period`, whose `root` the caller
    /// read from the chain. Any later period may follow the newest table
    /// held, so a validator that missed a period can pick up again; and the
    /// period just before the newest table held may still be filled in,
    /// which is what a node needs that got the next table but joined too
    /// late for the current one.
    pub fn on_trusted_root(&mut self, period: u64, root: Hash24) {
        if self.has_period(period)
            || period.saturating_add(1) < self.latest_period()
            || self
                .incoming
                .get(&period)
                .is_some_and(|incoming| incoming.root == root)
        {
            return;
        }
        let total = num_chunks(self.period_slots);
        self.incoming.insert(
            period,
            Incoming {
                period,
                root,
                chunks: vec![None; total as usize],
                missing: total,
            },
        );
        // A handful of periods at most are ever in flight.
        while self.incoming.len() > MAX_TABLES_IN_FLIGHT {
            self.incoming.pop_first();
        }
    }

    /// Accepts one chunk of the table being collected. Returns the period
    /// whose table became complete and was installed, if this chunk finished it.
    pub fn on_chunk(&mut self, chunk: &Chunk) -> Result<Option<u64>, RotationError> {
        if self.has_period(chunk.period) {
            return Ok(None);
        }
        let Some(incoming) = self.incoming.get_mut(&chunk.period) else {
            return Err(RotationError::UnknownRoot);
        };
        let total = incoming.chunks.len();
        let index = chunk.index as usize;
        let table_len = self.period_slots as usize * KEYS_PER_SLOT * HASH_LEN;
        if index >= total || chunk.path.len() != chunk_path_len(self.period_slots) {
            return Err(RotationError::BadChunk);
        }
        let expected_len = if index + 1 == total {
            table_len - index * CHUNK_LEN
        } else {
            CHUNK_LEN
        };
        if chunk.data.len() != expected_len {
            return Err(RotationError::BadChunk);
        }
        let mut node = chunk_node(&chunk.data, self.period_slots);
        let mut position = index;
        for sibling in &chunk.path {
            node = if position % 2 == 0 {
                merkle_parent(&node, sibling)
            } else {
                merkle_parent(sibling, &node)
            };
            position /= 2;
        }
        if node != incoming.root {
            return Err(RotationError::BadChunk);
        }
        if incoming.chunks[index].is_none() {
            incoming.chunks[index] = Some(chunk.data.clone());
            incoming.missing -= 1;
        }
        if incoming.missing > 0 {
            return Ok(None);
        }
        let incoming = self.incoming.remove(&chunk.period).unwrap();
        let keys: Vec<u8> = incoming.chunks.into_iter().flatten().flatten().collect();
        let table = KeyTable::from_parts(incoming.period, self.period_slots, keys)
            .expect("chunk lengths were checked");
        self.tables.insert(incoming.period, Arc::new(table));
        Ok(Some(incoming.period))
    }

    /// The table held for `period`, encoded for keeping on disk.
    pub fn table_bytes(&self, period: u64) -> Option<Vec<u8>> {
        self.tables.get(&period).map(|table| table.to_bytes())
    }

    /// Installs a table that was kept on disk from an earlier run. It is
    /// trusted no more than a table arriving from the network: it must be
    /// for this validator's period length and hash to `root`, the root the
    /// validator committed on chain for that period. Returns whether it was
    /// installed.
    pub fn install_saved_table(&mut self, period: u64, bytes: &[u8], root: &Hash24) -> bool {
        if self.has_period(period) {
            return false;
        }
        let Some(table) = KeyTable::from_bytes(bytes) else {
            return false;
        };
        if table.period() != period
            || table.slots() != self.period_slots
            || table_root(&table) != *root
        {
            return false;
        }
        self.incoming.remove(&period);
        self.tables.insert(period, Arc::new(table));
        true
    }

    /// Forgets tables older than the period before `current_period`.
    pub fn prune(&mut self, current_period: u64) {
        let latest = self.latest_period();
        self.tables
            .retain(|period, _| *period + 1 >= current_period || *period == latest);
        self.trees.retain(|period, _| self.tables.contains_key(period));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SEED: [u8; 32] = [31; 32];
    const VALIDATOR: [u8; 32] = [32; 32];
    /// 8 slots = 4 chunks of two slots.
    const PERIOD_SLOTS: u32 = 8;

    fn setup() -> (VoteSigner, PeerKeys) {
        let signer = VoteSigner::new(SEED, VALIDATOR, PERIOD_SLOTS);
        let peer = PeerKeys::new(VALIDATOR, signer.key_table(0));
        (signer, peer)
    }

    /// The root for the period after `slot`'s, waiting for the background
    /// generation to finish.
    fn root(signer: &VoteSigner, slot: u64) -> (u64, Hash24) {
        loop {
            if let Some(root) = signer.next_root(slot) {
                return root;
            }
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
    }

    #[test]
    fn sizes_fit_one_datagram() {
        assert_eq!(num_chunks(PERIOD_SLOTS), 4);
        assert_eq!(num_chunks(7), 4);
        // The paper's epoch: 18,000 slots -> 9,000 chunks, 14-level paths.
        let paper_slots = crate::PAPER_EPOCH_SLOTS as u32;
        assert_eq!(num_chunks(paper_slots), 9_000);
        assert_eq!(chunk_path_len(paper_slots), 14);
        assert_eq!(CHUNK_LEN + chunk_path_len(paper_slots) * HASH_LEN, 960);
    }

    #[test]
    fn the_root_is_the_papers_per_key_merkle_root() {
        // Odd and one-slot tables included: padding must agree too.
        for slots in [1u32, 2, 5, 8] {
            let signer = VoteSigner::new(SEED, VALIDATOR, slots);
            let table = signer.key_table(3);
            let reference = crate::EpochPublicKeys::generate(&SEED, &VALIDATOR, 3, slots as usize);
            let tree = KeyTree::build(&table);
            assert_eq!(tree.root(), reference.root());
            assert_eq!(table_root(&table), reference.root());
            // Every key can be proven on its own, as an outside verifier needs.
            for slot_index in 0..slots {
                for key_index in 0..KEYS_PER_SLOT as u8 {
                    let (key, path) = tree.key_proof(&table, slot_index, key_index).unwrap();
                    assert_eq!(path.len(), 4 + slots.next_power_of_two().trailing_zeros() as usize);
                    assert!(crate::verify_path(
                        &tree.root(),
                        slot_index as usize,
                        usize::from(key_index),
                        &key,
                        &path
                    ));
                }
            }
            assert!(tree.key_proof(&table, slots, 0).is_none());
            // And whole chunks check against the same root.
            let mut peer = PeerKeys::new(VALIDATOR, signer.key_table(0));
            let (period, root) = root(&signer, 0);
            peer.on_trusted_root(period, root);
            let chunks = signer.distribution(0, num_chunks(slots) as usize);
            for chunk in &chunks {
                peer.on_chunk(chunk).unwrap();
            }
            assert!(peer.has_period(1), "{slots}-slot table did not install");
        }
    }

    #[test]
    fn signer_and_peer_prove_single_keys_against_the_root() {
        let (signer, mut peer) = setup();
        let root_0 = table_root(&signer.key_table(0));
        let (peer_key, peer_path) = peer.key_proof(5, 11).unwrap();
        assert!(crate::verify_path(&root_0, 5, 11, &peer_key, &peer_path));
        assert!(peer.key_proof(8, 0).is_none(), "no table for period 1 yet");
        // A table from elsewhere (the genesis account) serves at once.
        let seeded = VoteSigner::new(SEED, VALIDATOR, PERIOD_SLOTS);
        seeded.install_current_table(signer.key_table(0));
        assert_eq!(seeded.key_proof(5, 11), Some((peer_key, peer_path.clone())));
        // Otherwise the signer generates its table in the background.
        let own = loop {
            if let Some(own) = signer.key_proof(5, 11) {
                break own;
            }
            std::thread::sleep(std::time::Duration::from_millis(1));
        };
        assert_eq!(own, (peer_key, peer_path));
        // The next period's proof comes from the table being handed out.
        let (_, root_1) = root(&signer, 0);
        let (key, path) = signer.key_proof(9, 0).unwrap();
        assert!(crate::verify_path(&root_1, 1, 0, &key, &path));
    }

    #[test]
    fn keys_roll_over_from_period_to_period() {
        let (signer, mut peer) = setup();
        let vote = |slot| signer.sign_vote(VoteKind::Notarize, slot, b"block").unwrap();
        assert!(peer.verify_vote(VoteKind::Notarize, 3, b"block", &vote(3)));
        assert!(!peer.verify_vote(VoteKind::Notarize, 8, b"block", &vote(8)));

        for period in 0..4u64 {
            let first = period * u64::from(PERIOD_SLOTS);
            // The root for the next period is read from the chain.
            let (next_period, next_root) = root(&signer, first);
            assert_eq!(next_period, period + 1);
            assert_eq!(next_root, table_root(&signer.key_table(next_period)));
            peer.on_trusted_root(next_period, next_root);
            for slot in first..first + u64::from(PERIOD_SLOTS) {
                for chunk in signer.distribution(slot, 2) {
                    peer.on_chunk(&chunk).unwrap();
                }
            }
            assert_eq!(peer.latest_period(), period + 1);
            let slot = first + u64::from(PERIOD_SLOTS) + 5;
            assert!(peer.verify_vote(VoteKind::Notarize, slot, b"block", &vote(slot)));
            peer.prune(period + 1);
        }
        assert!(!peer.has_period(0));
        assert!(peer.has_period(3) && peer.has_period(4));
    }

    #[test]
    fn chunks_can_arrive_in_any_order_and_more_than_once() {
        let (signer, mut peer) = setup();
        let (period, next_root) = root(&signer, 0);
        let mut chunks = signer.distribution(0, 4);
        // Without the root from the chain a chunk cannot be checked.
        assert_eq!(peer.on_chunk(&chunks[0]), Err(RotationError::UnknownRoot));
        peer.on_trusted_root(period, next_root);
        assert!(peer.is_collecting(1));
        chunks.reverse();
        assert_eq!(peer.on_chunk(&chunks[0]), Ok(None));
        assert_eq!(peer.on_chunk(&chunks[0]), Ok(None));
        assert_eq!(peer.on_chunk(&chunks[1]), Ok(None));
        assert_eq!(peer.on_chunk(&chunks[2]), Ok(None));
        assert_eq!(peer.on_chunk(&chunks[3]), Ok(Some(1)));
        assert_eq!(peer.on_chunk(&chunks[1]), Ok(None));
        assert_eq!(*peer.tables[&1], signer.key_table(1));
    }

    #[test]
    fn a_saved_table_is_installed_only_if_it_matches_the_root() {
        let (signer, mut peer) = setup();
        let (period, root) = root(&signer, 0);
        assert_eq!(period, 1);
        let table = signer.key_table(period);
        let bytes = table.to_bytes();
        // Wrong root, wrong period, damaged bytes: refused.
        assert!(!peer.install_saved_table(period, &bytes, &[9; HASH_LEN]));
        assert!(!peer.install_saved_table(period + 1, &bytes, &root));
        let mut damaged = bytes.clone();
        let last = damaged.len() - 1;
        damaged[last] ^= 1;
        assert!(!peer.install_saved_table(period, &damaged, &root));
        assert!(!peer.install_saved_table(period, &bytes[1..], &root));
        assert!(!peer.has_period(period));
        // The real table: installed, usable, and given back unchanged.
        assert!(peer.install_saved_table(period, &bytes, &root));
        assert!(peer.has_period(period));
        assert!(!peer.install_saved_table(period, &bytes, &root));
        assert_eq!(peer.table_bytes(period), Some(bytes));
        let slot = u64::from(PERIOD_SLOTS) + 3;
        let proof = signer.sign_vote(VoteKind::Notarize, slot, b"block").unwrap();
        assert!(peer.verify_vote(VoteKind::Notarize, slot, b"block", &proof));
    }

    #[test]
    fn chunks_of_another_table_are_rejected() {
        let (signer, mut peer) = setup();
        let (period, next_root) = root(&signer, 0);
        peer.on_trusted_root(period, next_root);
        // Someone without the validator's seed sends their own table.
        let impostor = VoteSigner::new([99; 32], VALIDATOR, PERIOD_SLOTS);
        root(&impostor, 0);
        for chunk in impostor.distribution(0, 4) {
            assert_eq!(peer.on_chunk(&chunk), Err(RotationError::BadChunk));
        }
        assert_eq!(peer.latest_period(), 0);
    }

    #[test]
    fn a_tampered_chunk_is_rejected() {
        let (signer, mut peer) = setup();
        let (period, next_root) = root(&signer, 0);
        peer.on_trusted_root(period, next_root);
        let chunks = signer.distribution(0, 4);

        let mut bad_data = chunks[0].clone();
        bad_data.data[0] ^= 1;
        assert_eq!(peer.on_chunk(&bad_data), Err(RotationError::BadChunk));
        let mut wrong_index = chunks[0].clone();
        wrong_index.index = 1;
        assert_eq!(peer.on_chunk(&wrong_index), Err(RotationError::BadChunk));
        let mut bad_path = chunks[0].clone();
        bad_path.path[0][0] ^= 1;
        assert_eq!(peer.on_chunk(&bad_path), Err(RotationError::BadChunk));
        let mut short = chunks[0].clone();
        short.data.pop();
        assert_eq!(peer.on_chunk(&short), Err(RotationError::BadChunk));

        assert_eq!(peer.latest_period(), 0);
        for chunk in &chunks {
            peer.on_chunk(chunk).unwrap();
        }
        assert_eq!(peer.latest_period(), 1);
    }

    #[test]
    fn a_validator_that_missed_a_period_can_pick_up_again() {
        let (signer, mut peer) = setup();
        // The peer never got period 1. The chain later shows the root for
        // period 3; that is enough to collect and use period 3's table.
        let slot_in_period_2 = 2 * u64::from(PERIOD_SLOTS);
        let (period, next_root) = root(&signer, slot_in_period_2);
        assert_eq!(period, 3);
        peer.on_trusted_root(period, next_root);
        for chunk in signer.distribution(slot_in_period_2, 4) {
            peer.on_chunk(&chunk).unwrap();
        }
        let slot = 3 * u64::from(PERIOD_SLOTS) + 1;
        let vote = signer.sign_vote(VoteKind::Skip, slot, b"").unwrap();
        assert!(peer.verify_vote(VoteKind::Skip, slot, b"", &vote));
    }

    #[test]
    fn a_node_that_joined_late_completes_the_current_table() {
        let (signer, _) = setup();
        // The signer lives through period 0 and hands out period 1's table.
        let (_, root_1) = root(&signer, 0);
        assert_eq!(signer.distribution(0, 4).len(), 4);
        assert!(signer.current_distribution(0, 4).is_empty(), "period 0's table is on chain");
        // Period 1 starts: the table for period 2 is prepared, and period
        // 1's table becomes the one that is re-sent.
        let first_slot = u64::from(PERIOD_SLOTS);
        let (_, root_2) = root(&signer, first_slot);

        // A peer that only has the genesis table now collects both the
        // current and the next table, with chunks of the two interleaved.
        let mut late = PeerKeys::new(VALIDATOR, signer.key_table(0));
        late.on_trusted_root(1, root_1);
        late.on_trusted_root(2, root_2);
        let vote = signer.sign_vote(VoteKind::Skip, first_slot + 3, b"").unwrap();
        assert!(!late.verify_vote(VoteKind::Skip, first_slot + 3, b"", &vote));
        for slot in first_slot..first_slot + 4 {
            let current = signer.current_distribution(slot, 1);
            assert_eq!((current.len(), current[0].period), (1, 1));
            assert!(signer.current_distribution(slot, 1).is_empty(), "once per slot");
            for chunk in signer.distribution(slot, 1).iter().chain(&current) {
                late.on_chunk(chunk).unwrap();
            }
        }
        assert!(late.has_period(1) && late.has_period(2));
        assert!(late.verify_vote(VoteKind::Skip, first_slot + 3, b"", &vote));

        // A peer that already holds the next table can still fill in the
        // current one.
        let mut gap = PeerKeys::new(VALIDATOR, signer.key_table(0));
        gap.on_trusted_root(2, root_2);
        for chunk in signer.distribution(first_slot + 4, 4) {
            gap.on_chunk(&chunk).unwrap();
        }
        assert!(gap.has_period(2) && !gap.has_period(1));
        gap.on_trusted_root(1, root_1);
        for chunk in signer.current_distribution(first_slot + 5, 4) {
            gap.on_chunk(&chunk).unwrap();
        }
        assert!(gap.has_period(1));
    }

    #[test]
    fn distribution_cycles_through_the_table_once_per_slot() {
        let (signer, _) = setup();
        root(&signer, 1);
        let first = signer.distribution(1, 3);
        assert_eq!(first.iter().map(|c| c.index).collect::<Vec<_>>(), [0, 1, 2]);
        assert!(signer.distribution(1, 3).is_empty());
        let second = signer.distribution(2, 3);
        assert_eq!(second.iter().map(|c| c.index).collect::<Vec<_>>(), [3, 0, 1]);
        // Slot 8 starts period 1, so the signer switches to period 2's table.
        assert_eq!(root(&signer, 8).0, 2);
        let chunks = signer.distribution(8, 1);
        assert_eq!((chunks[0].period, chunks[0].index), (2, 0));
    }

    #[test]
    fn future_roots_match_the_tables_generated_later() {
        let validator = [3u8; 32];
        let signer = VoteSigner::new([4u8; 32], validator, 8);
        let wait = |period| loop {
            if let Some(root) = signer.future_root(period) {
                break root;
            }
            std::thread::sleep(std::time::Duration::from_millis(1));
        };
        let (root_3, root_4) = (wait(3), wait(4));
        assert_ne!(root_3, root_4);
        assert_eq!(root_3, table_root(&signer.key_table(3)));
        // The same root comes out when period 3 is the next one (slots 16..24 are period 2).
        let next = loop {
            if let Some(next) = signer.next_root(17) {
                break next;
            }
            std::thread::sleep(std::time::Duration::from_millis(1));
        };
        assert_eq!(next, (3, root_3));
    }
}
