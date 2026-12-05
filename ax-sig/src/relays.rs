//! Relays for the leader's block commitment.
//!
//! Alpenglow white paper v1.2, definition 53: "After broadcasting all k
//! slices that make up a block b, the leader sends Γ copies of their signed
//! block commitment (NotarVote(slot(b), hash(b))) to Γ relays. These relays
//! are randomly chosen in the same way as the relays of a slice. The relays
//! just forward the block commitment in the same way as shreds. A validator
//! only emits the Block event after also receiving at least γ of the
//! leader's matching block commitments from different relays. If a validator
//! receives two valid but conflicting block commitments, it has evidence of
//! leader equivocation".
//!
//! This module has the two pieces that do not depend on the validator: who
//! the relays of a slot are, and the bookkeeping of copies per block.
//!
//! Relay choice is the paper's partition sampling (section 6.1, definition
//! 75, "PS-P") with the simple partitioning it names: order the validators
//! at random and cut after every 1/k of the stake. [`sample_relays`] is
//! used for the relays of a slice (Rotor, section 2.2) and, through
//! [`relay_positions`], for the relays of a block commitment, which the
//! paper says are "chosen in the same way". The randomness is a hash of
//! public data (slot, slice, leader), so every node computes the same list.

use {
    sha2::{Digest, Sha256},
    std::collections::HashMap,
};

/// Γ: relay positions per slot.
pub const RELAYS: usize = 64;
/// γ: positions whose relays must have delivered a commitment before a
/// validator acts on it. Rotor's data/coding split is 32 of 64.
pub const COPIES_NEEDED: u32 = 32;

/// A reproducible stream of random numbers: SHA-256 over a seed and a
/// counter.
struct Stream {
    seed: [u8; 32],
    counter: u64,
}

impl Stream {
    fn next_u128(&mut self) -> u128 {
        let mut hasher = Sha256::new();
        hasher.update(self.seed);
        hasher.update(self.counter.to_le_bytes());
        self.counter += 1;
        u128::from_le_bytes(hasher.finalize()[..16].try_into().unwrap())
    }

    /// A number below `bound`. The bias of the reduction is below 2^-58 for
    /// the bounds used here (at most 2^70).
    fn below(&mut self, bound: u128) -> u128 {
        self.next_u128() % bound
    }

    fn shuffle<T>(&mut self, items: &mut [T]) {
        for last in (1..items.len()).rev() {
            let pick = self.below(last as u128 + 1) as usize;
            items.swap(last, pick);
        }
    }
}

/// Γ relays sampled by stake with the paper's partition sampling
/// (definition 75), as indexes into `stakes` (validators in an order every
/// node agrees on). `None` if there is no stake.
///
/// 1. A validator with a share of the stake of at least 1/Γ gets
///    ⌊share · Γ⌋ relay positions outright; only the rest of its stake
///    takes part in what follows.
/// 2. The remaining stake is laid out in a random order of validators and
///    cut into the k remaining bins of equal stake.
/// 3. One validator is drawn from each bin, by its stake inside the bin.
///
/// Positions are then put in a random order, so that which shred of a
/// slice a validator relays does not depend on its stake.
pub fn sample_relays(seed: &[u8; 32], stakes: &[u64]) -> Option<[u16; RELAYS]> {
    let total: u128 = stakes.iter().map(|stake| u128::from(*stake)).sum();
    if total == 0 || stakes.len() > usize::from(u16::MAX) {
        return None;
    }
    let mut stream = Stream { seed: *seed, counter: 0 };
    let mut relays = Vec::with_capacity(RELAYS);
    // Stake is counted in units of 1/Γ of a lamport, which makes a bin
    // exactly `total` units wide.
    let mut remaining: Vec<(u16, u128)> = Vec::new();
    for (validator, stake) in stakes.iter().enumerate() {
        let scaled = u128::from(*stake) * RELAYS as u128;
        relays.extend(std::iter::repeat_n(validator as u16, (scaled / total) as usize));
        if scaled % total > 0 {
            remaining.push((validator as u16, scaled % total));
        }
    }
    let bins = RELAYS - relays.len();
    stream.shuffle(&mut remaining);
    let (mut next, mut passed) = (0usize, 0u128);
    for bin in 0..bins {
        // The draws move forward through the layout, one bin at a time.
        let point = bin as u128 * total + stream.below(total);
        while passed + remaining[next].1 <= point {
            passed += remaining[next].1;
            next += 1;
        }
        relays.push(remaining[next].0);
    }
    stream.shuffle(&mut relays);
    relays.try_into().ok()
}

/// The seed for the relays of one slice of a block (white paper 2.2: "We
/// sample relays for every slice").
pub fn slice_seed(slot: u64, slice: u32, leader: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"agave-rotor-slice-relays-v1");
    hasher.update(slot.to_le_bytes());
    hasher.update(slice.to_le_bytes());
    hasher.update(leader);
    hasher.finalize().into()
}

/// The validator holding each relay position for the block commitment of
/// `slot`, as an index into `stakes` (validators in an order every node
/// agrees on). `None` if there is no stake.
pub fn relay_positions(slot: u64, stakes: &[u64]) -> Option<[u16; RELAYS]> {
    let mut hasher = Sha256::new();
    hasher.update(b"agave-commitment-relays-v2");
    hasher.update(slot.to_le_bytes());
    sample_relays(&hasher.finalize().into(), stakes)
}

/// The relay positions `validator` holds, as a bit set.
pub fn positions_held(positions: &[u16; RELAYS], validator: u16) -> u64 {
    positions
        .iter()
        .enumerate()
        .filter(|(_, holder)| **holder == validator)
        .fold(0u64, |bits, (position, _)| bits | (1 << position))
}

/// What recording a copy changed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Recorded {
    /// The copy covered relay positions not covered before.
    pub new_positions: bool,
    /// This is the first valid commitment seen for that block.
    pub first_for_block: bool,
    /// The block just reached [`COPIES_NEEDED`] positions.
    pub became_ready: bool,
    /// A valid commitment for another block of the same slot was already
    /// held, and this is the first time the conflict is noticed: the block
    /// id of the earlier commitment.
    pub conflicts_with: Option<[u8; 32]>,
}

/// The commitments one node has seen for one slot.
#[derive(Default)]
pub struct SlotCommitments {
    /// Block id -> relay positions that delivered a valid commitment.
    by_block: HashMap<[u8; 32], u64>,
    first_block: Option<[u8; 32]>,
    conflict_noticed: bool,
}

impl SlotCommitments {
    /// True if recording `positions` for `block_id` would add nothing.
    pub fn covers(&self, block_id: &[u8; 32], positions: u64) -> bool {
        self.by_block
            .get(block_id)
            .is_some_and(|held| held & positions == positions)
    }

    /// Records a commitment for `block_id`, already checked to carry the
    /// leader's valid signature, delivered through relay `positions`.
    pub fn record(&mut self, block_id: [u8; 32], positions: u64) -> Recorded {
        let first_for_block = !self.by_block.contains_key(&block_id);
        let held = self.by_block.entry(block_id).or_default();
        let before = *held;
        *held |= positions;
        let ready = |bits: u64| bits.count_ones() >= COPIES_NEEDED;
        let conflicts_with = match self.first_block {
            None => {
                self.first_block = Some(block_id);
                None
            }
            Some(first) if first != block_id && !self.conflict_noticed => {
                self.conflict_noticed = true;
                Some(first)
            }
            Some(_) => None,
        };
        Recorded {
            new_positions: *held != before,
            first_for_block,
            became_ready: !ready(before) && ready(*held),
            conflicts_with,
        }
    }

    /// True once the leader is known to have committed to two blocks.
    pub fn equivocated(&self) -> bool {
        self.conflict_noticed
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relays_follow_stake_and_are_the_same_everywhere() {
        let stakes = [70u64, 20, 10, 0];
        let positions = relay_positions(9, &stakes).unwrap();
        assert_eq!(positions, relay_positions(9, &stakes).unwrap());
        assert_ne!(positions, relay_positions(10, &stakes).unwrap());
        // A validator without stake is never a relay, and every position has a holder.
        assert_eq!(positions_held(&positions, 3), 0);
        let held: Vec<u64> = (0..4).map(|v| positions_held(&positions, v)).collect();
        assert_eq!(held.iter().fold(0, |all, bits| all | bits), u64::MAX);
        assert_eq!(held.iter().map(|bits| bits.count_ones()).sum::<u32>(), RELAYS as u32);
        // Over many slots the share of positions tracks the share of stake.
        let mut counts = [0u32; 4];
        for slot in 0..500 {
            for holder in relay_positions(slot, &stakes).unwrap() {
                counts[usize::from(holder)] += 1;
            }
        }
        let share = |v: usize| f64::from(counts[v]) / (500.0 * RELAYS as f64);
        assert!((share(0) - 0.7).abs() < 0.02 && (share(1) - 0.2).abs() < 0.02);
        assert_eq!(counts[3], 0);
        // A lone validator holds every position; no stake, no relays.
        assert_eq!(positions_held(&relay_positions(1, &[5]).unwrap(), 0), u64::MAX);
        assert_eq!(relay_positions(1, &[0, 0]), None);
    }

    fn count(relays: &[u16; RELAYS], validator: u16) -> usize {
        relays.iter().filter(|relay| **relay == validator).count()
    }

    #[test]
    fn partition_sampling_gives_large_stakes_their_whole_bins() {
        // 50%, 26.6% and many small validators: 32 and 17 positions are
        // certain, and no draw can give more than one extra.
        let mut stakes = vec![3_000u64, 1_596];
        stakes.extend(std::iter::repeat_n(1, 1_404));
        for round in 0..200u64 {
            let relays = sample_relays(&slice_seed(round, 3, &[7; 32]), &stakes).unwrap();
            assert_eq!(count(&relays, 0), 32);
            assert!((17..=18).contains(&count(&relays, 1)));
        }
    }

    #[test]
    fn partition_sampling_spreads_equal_stakes() {
        // 64 equal validators hold exactly one position each, 32 hold two.
        for (validators, each) in [(64usize, 1usize), (32, 2), (1, 64)] {
            let stakes = vec![9u64; validators];
            let relays = sample_relays(&[1; 32], &stakes).unwrap();
            assert!((0..validators).all(|v| count(&relays, v as u16) == each));
        }
        // 128 equal validators: two per bin, so nobody is drawn twice.
        // Plain sampling with replacement would repeat somebody almost surely.
        let relays = sample_relays(&[2; 32], &[5u64; 128]).unwrap();
        assert!((0..128).all(|v| count(&relays, v) <= 1));
        // 640 equal validators, ten per bin: still at most one position each.
        for round in 0..50u8 {
            let relays = sample_relays(&[round; 32], &[5u64; 640]).unwrap();
            assert!((0..640).all(|v| count(&relays, v) <= 1));
        }
    }

    #[test]
    fn partition_sampling_is_fair_and_reproducible() {
        let stakes = [400u64, 300, 150, 100, 49, 1, 0];
        let total: u64 = stakes.iter().sum();
        let rounds = 4_000u64;
        let mut counts = [0usize; 7];
        let mut first_position = [0usize; 7];
        for round in 0..rounds {
            let seed = slice_seed(round, 0, &[0; 32]);
            let relays = sample_relays(&seed, &stakes).unwrap();
            assert_eq!(relays, sample_relays(&seed, &stakes).unwrap());
            first_position[usize::from(relays[0])] += 1;
            for relay in relays {
                counts[usize::from(relay)] += 1;
            }
        }
        // The expected number of positions is Γ times the share of stake,
        // also for the validator far below one bin.
        for (validator, stake) in stakes.iter().enumerate() {
            let expected = (rounds * RELAYS as u64 * stake) as f64 / total as f64;
            let got = counts[validator] as f64;
            assert!((got - expected).abs() <= 0.02 * expected + 40.0, "{validator}: {got} vs {expected}");
        }
        assert_eq!(counts[6], 0);
        // Which position a validator holds does not follow from its stake.
        let expected = rounds as f64 * 0.4;
        assert!((first_position[0] as f64 - expected).abs() < 0.1 * expected);
        // Slices of one slot, and leaders, get different relays.
        let relays = |slice, leader| sample_relays(&slice_seed(5, slice, &[leader; 32]), &stakes);
        assert_ne!(relays(0, 1), relays(1, 1));
        assert_ne!(relays(0, 1), relays(0, 2));
    }

    #[test]
    fn a_block_is_ready_after_enough_relay_positions() {
        let (a, b) = ([1u8; 32], [2u8; 32]);
        let mut slot = SlotCommitments::default();
        // 20 positions from one relay.
        let first = slot.record(a, (1 << 20) - 1);
        assert_eq!(
            first,
            Recorded { new_positions: true, first_for_block: true, became_ready: false, conflicts_with: None }
        );
        assert!(slot.covers(&a, 0b1011) && !slot.covers(&a, 1 << 40) && !slot.covers(&b, 1));
        // The same relay again adds nothing.
        assert_eq!(slot.record(a, 0xff), Recorded::default());
        // 12 more positions from another relay reach 32.
        let second = slot.record(a, ((1 << 12) - 1) << 20);
        assert!(second.became_ready && second.new_positions && !second.first_for_block);
        // Ready is reported once.
        assert!(!slot.record(a, 1 << 40).became_ready);
        assert!(!slot.equivocated());

        // A valid commitment for another block is a conflict, reported once,
        // however few relays delivered it.
        let conflict = slot.record(b, 1 << 63);
        assert_eq!(conflict.conflicts_with, Some(a));
        assert!(conflict.first_for_block && !conflict.became_ready);
        assert_eq!(slot.record(b, 1 << 62).conflicts_with, None);
        assert!(slot.equivocated());
    }
}
