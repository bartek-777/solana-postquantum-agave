//! Keeps only the shreds of an erasure batch that agree with most of the
//! others.
//!
//! PoC, after the Alpenglow white paper v1.2, section 5.3: without
//! a leader signature "byzantine relays may produce fraudulent shreds which
//! do not match the data sent by the leader. This can be discovered directly
//! when receiving a slice, because the slice root derived from a malicious
//! shred's Merkle path either does not match the shred or produces a
//! different slice root. When putting together a slice, each node must make
//! sure that they only consider shreds that match the predominant slice
//! root of the slice."
//!
//! Agave's store keeps whichever Merkle root it sees first for an erasure
//! batch and refuses the rest, so one early junk shred could shut the real
//! batch out. This filter sits in front of the store. It holds the shreds of
//! a batch, grouped by Merkle root, and lets one group through:
//!
//! * as soon as a group has enough shreds to rebuild the batch (32 of 64),
//!   which junk from fewer than half of this node's senders cannot reach; or
//! * when the batch has been waiting [`HOLD`], the largest group so far.
//!
//! After that, shreds of that root pass straight through and shreds of any
//! other root are dropped. Shreds obtained by repair are not filtered.

use {
    solana_clock::Slot,
    solana_hash::Hash,
    solana_ledger::shred::{self, DATA_SHREDS_PER_FEC_BLOCK},
    std::{
        collections::HashMap,
        sync::atomic::{AtomicU64, Ordering},
        time::{Duration, Instant},
    },
};

/// How long the first shred of a batch waits for a root to reach the count
/// that rebuilds the batch.
pub const HOLD: Duration = Duration::from_millis(200);
/// Batches are forgotten this long after their first shred.
const FORGET_AFTER: Duration = Duration::from_secs(30);
/// Different roots tracked per batch; more than this is noise.
const MAX_ROOTS_PER_BATCH: usize = 4;
/// Shreds held per root: a batch has 64.
const MAX_HELD_PER_ROOT: usize = 2 * DATA_SHREDS_PER_FEC_BLOCK;

/// PoC: shreds dropped because their erasure batch settled on another root,
/// and batches in which more than one root was seen, across all nodes in
/// this process.
pub static FRAGMENTS_WITH_MINORITY_ROOT: AtomicU64 = AtomicU64::new(0);
pub static BATCHES_WITH_CONFLICTING_ROOTS: AtomicU64 = AtomicU64::new(0);

struct Batch {
    first_seen: Instant,
    /// The root this batch settled on.
    settled: Option<Hash>,
    /// Shreds held per root, until the batch settles.
    held: Vec<(Hash, Vec<shred::Payload>)>,
}

#[derive(Default)]
pub struct PredominantRootFilter {
    batches: HashMap<(Slot, /*fec set index:*/ u32), Batch>,
}

impl PredominantRootFilter {
    /// Takes a shred that arrived through Turbine; appends to `out` every
    /// shred that may go on to the store as a result.
    pub fn push(&mut self, shred: shred::Payload, now: Instant, out: &mut Vec<shred::Payload>) {
        let (Some(slot), Some(fec_set_index), Some(root)) = (
            shred::layout::get_slot(shred.as_ref()),
            shred::layout::get_fec_set_index(shred.as_ref()),
            shred::layout::get_merkle_root(shred.as_ref()),
        ) else {
            return;
        };
        let batch = self.batches.entry((slot, fec_set_index)).or_insert(Batch {
            first_seen: now,
            settled: None,
            held: Vec::new(),
        });
        if let Some(settled) = batch.settled {
            if settled == root {
                out.push(shred);
            } else {
                FRAGMENTS_WITH_MINORITY_ROOT.fetch_add(1, Ordering::Relaxed);
            }
            return;
        }
        let position = match batch.held.iter().position(|(held_root, _)| *held_root == root) {
            Some(position) => position,
            None if batch.held.len() < MAX_ROOTS_PER_BATCH => {
                if batch.held.len() == 1 {
                    BATCHES_WITH_CONFLICTING_ROOTS.fetch_add(1, Ordering::Relaxed);
                }
                batch.held.push((root, Vec::new()));
                batch.held.len() - 1
            }
            None => {
                FRAGMENTS_WITH_MINORITY_ROOT.fetch_add(1, Ordering::Relaxed);
                return;
            }
        };
        let group = &mut batch.held[position].1;
        if group.len() < MAX_HELD_PER_ROOT {
            group.push(shred);
        }
        if group.len() >= DATA_SHREDS_PER_FEC_BLOCK {
            Self::settle(batch, position, out);
        }
    }

    /// Settles batches that have waited [`HOLD`] on their largest group, and
    /// forgets old ones. Call regularly.
    pub fn release_overdue(&mut self, now: Instant, out: &mut Vec<shred::Payload>) {
        for batch in self.batches.values_mut() {
            if batch.settled.is_none() && now.duration_since(batch.first_seen) >= HOLD {
                // The largest group; the earliest seen wins a tie.
                let largest = (0..batch.held.len())
                    .rev()
                    .max_by_key(|position| batch.held[*position].1.len());
                if let Some(position) = largest {
                    Self::settle(batch, position, out);
                }
            }
        }
        self.batches
            .retain(|_, batch| now.duration_since(batch.first_seen) < FORGET_AFTER);
    }

    fn settle(batch: &mut Batch, position: usize, out: &mut Vec<shred::Payload>) {
        let held = std::mem::take(&mut batch.held);
        for (index, (root, shreds)) in held.into_iter().enumerate() {
            if index == position {
                batch.settled = Some(root);
                out.extend(shreds);
            } else {
                FRAGMENTS_WITH_MINORITY_ROOT.fetch_add(shreds.len() as u64, Ordering::Relaxed);
            }
        }
    }

    /// Batches currently tracked.
    pub fn len(&self) -> usize {
        self.batches.len()
    }

    pub fn is_empty(&self) -> bool {
        self.batches.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use {
        super::*,
        solana_entry::entry::Entry,
        solana_keypair::Keypair,
        solana_ledger::shred::{ProcessShredsStats, ReedSolomonCache, Shredder},
    };

    /// The first erasure batch of one version of the block in `slot`.
    fn batch(slot: Slot) -> Vec<shred::Payload> {
        let shredder = Shredder::new(slot, slot - 1, 0, 0).unwrap();
        let entries = vec![Entry::new(&Hash::new_unique(), 1, vec![])];
        let (data, coding) = shredder.entries_to_merkle_shreds_for_tests(
            &Keypair::new(),
            &entries,
            true,
            Hash::new_unique(),
            0,
            0,
            &ReedSolomonCache::default(),
            &mut ProcessShredsStats::default(),
        );
        let shreds: Vec<_> = data
            .iter()
            .chain(&coding)
            .filter(|shred| shred.fec_set_index() == 0)
            .map(|shred| shred.payload().clone())
            .collect();
        assert_eq!(shreds.len(), 2 * DATA_SHREDS_PER_FEC_BLOCK);
        shreds
    }

    fn root(shred: &shred::Payload) -> Hash {
        shred::layout::get_merkle_root(shred.as_ref()).unwrap()
    }

    #[test]
    fn the_root_most_shreds_agree_on_wins() {
        let (real, junk) = (batch(7), batch(7));
        assert_ne!(root(&real[0]), root(&junk[0]));
        let mut filter = PredominantRootFilter::default();
        let now = Instant::now();
        let mut out = Vec::new();

        // Junk arrives first: ten shreds of another version of the batch.
        for shred in &junk[..10] {
            filter.push(shred.clone(), now, &mut out);
        }
        // The real shreds follow. Nothing is let through until one root has
        // enough shreds to rebuild the batch.
        for shred in &real[..31] {
            filter.push(shred.clone(), now, &mut out);
        }
        assert!(out.is_empty());
        filter.push(real[31].clone(), now, &mut out);
        assert_eq!(out.len(), 32);
        assert!(out.iter().all(|shred| root(shred) == root(&real[0])));
        // From then on the real root passes straight through and junk is dropped.
        out.clear();
        filter.push(real[40].clone(), now, &mut out);
        filter.push(junk[40].clone(), now, &mut out);
        assert_eq!(out.len(), 1);
        assert_eq!(root(&out[0]), root(&real[0]));
        assert_eq!(filter.len(), 1);
    }

    #[test]
    fn a_batch_that_stays_small_settles_on_its_largest_group_after_the_hold() {
        let (real, junk) = (batch(9), batch(9));
        let mut filter = PredominantRootFilter::default();
        let start = Instant::now();
        let mut out = Vec::new();
        filter.push(junk[0].clone(), start, &mut out);
        for shred in &real[..5] {
            filter.push(shred.clone(), start, &mut out);
        }
        filter.release_overdue(start + HOLD / 2, &mut out);
        assert!(out.is_empty());
        filter.release_overdue(start + HOLD, &mut out);
        assert_eq!(out.len(), 5);
        assert!(out.iter().all(|shred| root(shred) == root(&real[0])));
        // Batches of other slots are independent, and old ones are forgotten.
        let other = batch(10);
        out.clear();
        for shred in &other[..32] {
            filter.push(shred.clone(), start + HOLD, &mut out);
        }
        assert_eq!(out.len(), 32);
        filter.release_overdue(start + FORGET_AFTER + HOLD, &mut out);
        assert!(filter.is_empty());
    }
}
