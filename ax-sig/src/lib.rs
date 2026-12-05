//! Proof of concept of **Ax** ("Alpenglow XMSS"), the hash-based vote
//! signature of Alpenglow white paper v1.2, section 5.2.
//!
//! The paper fixes the parameters (table 13, recommended row): target-sum
//! Winternitz one-time signatures with `w = 32`, target sum `T = 781`,
//! 192-bit security, 24-byte hashes, 952-byte signatures and 24-byte public
//! keys. It does not publish an exact encoding or name the hash function, so
//! the choices below (SHA-256 truncated to 24 bytes, the tweak layout, the
//! digest-to-chunk mapping) are this prototype's own and are **not**
//! wire-compatible with any other implementation.
//!
//! How it works: a one-time key is 39 hash chains of length 32. The message
//! digest is split into 39 five-bit chunks `x_i`; the signer grinds a 16-byte
//! randomizer until the chunks sum to exactly `T`, then reveals position
//! `x_i` of chain `i`. A verifier walks each chain to its end and compares
//! the compressed ends with the public key. Because the sum is fixed, a
//! forger who can only walk chains forward cannot produce a different valid
//! chunk vector, so no checksum chains are needed.
//!
//! Unaudited prototype code. A one-time key must sign one message only.
#![allow(clippy::arithmetic_side_effects)]

pub mod finality;
pub mod relays;
pub mod rotation;
pub mod votes;

use {
    rayon::prelude::*,
    sha2::{
        compress256,
        digest::generic_array::{typenum::U64, GenericArray},
        Digest, Sha256,
    },
};

/// Hash output size in bytes (192-bit security, NIST category 3).
pub const HASH_LEN: usize = 24;
/// Winternitz parameter: each chain has `W` positions, `0..=W-1`.
pub const W: usize = 32;
const LOG_W: usize = 5;
/// Number of hash chains: ceil(192 / log2(W)).
pub const CHAINS: usize = 39;
/// Required sum of the message chunks. Raised above the mean (604.5) to make
/// verification cheaper at the cost of signing time, as the paper recommends.
pub const TARGET_SUM: u32 = 781;
pub const RANDOMNESS_LEN: usize = 16;
pub const SIGNATURE_LEN: usize = RANDOMNESS_LEN + CHAINS * HASH_LEN;
pub const PUBLIC_KEY_LEN: usize = HASH_LEN;
/// Size of a signature on a message with no payload (skip/final votes).
pub const ZERO_BIT_SIGNATURE_LEN: usize = HASH_LEN;

/// Full one-time keys reserved per slot (paper, table 14 and figure 15).
pub const FULL_KEYS_PER_SLOT: usize = 9;
/// Zero-bit commitments reserved per slot.
pub const ZERO_BIT_KEYS_PER_SLOT: usize = 4;
pub const KEYS_PER_SLOT: usize = FULL_KEYS_PER_SLOT + ZERO_BIT_KEYS_PER_SLOT;
/// Epoch length suggested by the paper.
pub const PAPER_EPOCH_SLOTS: usize = 18_000;

pub type Hash24 = [u8; HASH_LEN];
pub type Signature = [u8; SIGNATURE_LEN];

const TWEAK_LEN: usize = 12;
const TAG_CHAIN: u8 = 0;
const TAG_DIGEST: u8 = 1;
const TAG_PUBLIC_KEY: u8 = 2;
const TAG_SECRET: u8 = 3;
const TAG_COMMITMENT: u8 = 4;
const TAG_MERKLE: u8 = 5;
const TAG_MESSAGE: u8 = 6;
const TAG_RANDOMNESS: u8 = 7;
const TAG_TWEAK: u8 = 8;

/// Binds a one-time key to its single use: validator, epoch, slot within the
/// epoch and key index within the slot. Mixed into every hash.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyTweak([u8; TWEAK_LEN]);

impl KeyTweak {
    pub fn new(validator: &[u8; 32], epoch: u64, slot_index: u32, key_index: u8) -> Self {
        let mut hasher = Sha256::new();
        hasher.update([TAG_TWEAK]);
        hasher.update(validator);
        hasher.update(epoch.to_le_bytes());
        hasher.update(slot_index.to_le_bytes());
        hasher.update([key_index]);
        let mut tweak = [0u8; TWEAK_LEN];
        tweak.copy_from_slice(&hasher.finalize()[..TWEAK_LEN]);
        Self(tweak)
    }
}

const SHA256_IV: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

/// SHA-256 of an input of at most 55 bytes: one compression call, no
/// streaming overhead. Every hot-path hash in Ax fits.
#[inline(always)]
fn sha256_one_block(input: &[u8]) -> [u8; 32] {
    debug_assert!(input.len() <= 55);
    let mut block = [0u8; 64];
    block[..input.len()].copy_from_slice(input);
    block[input.len()] = 0x80;
    block[56..].copy_from_slice(&((input.len() as u64) * 8).to_be_bytes());
    let mut state = SHA256_IV;
    compress256(
        &mut state,
        core::slice::from_ref(GenericArray::<u8, U64>::from_slice(&block)),
    );
    let mut out = [0u8; 32];
    for (word, chunk) in state.iter().zip(out.chunks_exact_mut(4)) {
        chunk.copy_from_slice(&word.to_be_bytes());
    }
    out
}

#[inline(always)]
fn truncate(hash: [u8; 32]) -> Hash24 {
    let mut out = [0u8; HASH_LEN];
    out.copy_from_slice(&hash[..HASH_LEN]);
    out
}

/// Walks chain `chain` from position `from` for `steps` steps.
#[inline]
fn walk_chain(tweak: &KeyTweak, chain: usize, from: usize, steps: usize, start: &Hash24) -> Hash24 {
    let mut input = [0u8; 1 + TWEAK_LEN + 2 + HASH_LEN];
    input[0] = TAG_CHAIN;
    input[1..1 + TWEAK_LEN].copy_from_slice(&tweak.0);
    input[1 + TWEAK_LEN] = chain as u8;
    let mut value = *start;
    for position in from..from + steps {
        input[2 + TWEAK_LEN] = position as u8;
        input[3 + TWEAK_LEN..].copy_from_slice(&value);
        value = truncate(sha256_one_block(&input));
    }
    value
}

fn chain_secret(seed: &[u8; 32], tweak: &KeyTweak, chain: usize) -> Hash24 {
    let mut input = [0u8; 1 + 32 + TWEAK_LEN + 1];
    input[0] = TAG_SECRET;
    input[1..33].copy_from_slice(seed);
    input[33..33 + TWEAK_LEN].copy_from_slice(&tweak.0);
    input[33 + TWEAK_LEN] = chain as u8;
    truncate(sha256_one_block(&input))
}

fn compress_chain_ends(tweak: &KeyTweak, ends: &[Hash24; CHAINS]) -> Hash24 {
    let mut hasher = Sha256::new();
    hasher.update([TAG_PUBLIC_KEY]);
    hasher.update(tweak.0);
    for end in ends {
        hasher.update(end);
    }
    truncate(hasher.finalize().into())
}

/// Reduces a message of any length to the 24 bytes that are signed.
pub fn message_digest(message: &[u8]) -> Hash24 {
    let mut hasher = Sha256::new();
    hasher.update([TAG_MESSAGE]);
    hasher.update(message);
    truncate(hasher.finalize().into())
}

/// The 39 five-bit chunks for (randomness, message), and their sum.
#[inline]
fn chunks(tweak: &KeyTweak, randomness: &[u8; RANDOMNESS_LEN], digest: &Hash24) -> ([u8; CHAINS], u32) {
    let mut input = [0u8; 1 + TWEAK_LEN + RANDOMNESS_LEN + HASH_LEN];
    input[0] = TAG_DIGEST;
    input[1..1 + TWEAK_LEN].copy_from_slice(&tweak.0);
    input[1 + TWEAK_LEN..1 + TWEAK_LEN + RANDOMNESS_LEN].copy_from_slice(randomness);
    input[1 + TWEAK_LEN + RANDOMNESS_LEN..].copy_from_slice(digest);
    let hash = sha256_one_block(&input);
    let mut out = [0u8; CHAINS];
    let mut sum = 0u32;
    for (i, chunk) in out.iter_mut().enumerate() {
        let bit = i * LOG_W;
        let pair = u16::from_le_bytes([hash[bit / 8], hash[bit / 8 + 1]]);
        *chunk = ((pair >> (bit % 8)) & (W as u16 - 1)) as u8;
        sum += u32::from(*chunk);
    }
    (out, sum)
}

/// Public key of the one-time key derived from `seed` for `tweak`.
pub fn public_key(seed: &[u8; 32], tweak: &KeyTweak) -> Hash24 {
    let mut ends = [[0u8; HASH_LEN]; CHAINS];
    for (chain, end) in ends.iter_mut().enumerate() {
        *end = walk_chain(tweak, chain, 0, W - 1, &chain_secret(seed, tweak, chain));
    }
    compress_chain_ends(tweak, &ends)
}

/// Signs `message` with the one-time key for `tweak`. Returns the signature
/// and the number of grinding attempts it took. The key must never sign a
/// second, different message.
pub fn sign(seed: &[u8; 32], tweak: &KeyTweak, message: &[u8]) -> (Signature, u64) {
    let digest = message_digest(message);

    // Randomizer: 8 bytes derived from the secret and the message, then a counter.
    let mut hasher = Sha256::new();
    hasher.update([TAG_RANDOMNESS]);
    hasher.update(seed);
    hasher.update(tweak.0);
    hasher.update(digest);
    let mut randomness = [0u8; RANDOMNESS_LEN];
    randomness[..8].copy_from_slice(&hasher.finalize()[..8]);

    let mut attempts = 0u64;
    let message_chunks = loop {
        randomness[8..].copy_from_slice(&attempts.to_le_bytes());
        attempts += 1;
        let (candidate, sum) = chunks(tweak, &randomness, &digest);
        if sum == TARGET_SUM {
            break candidate;
        }
    };

    let mut signature = [0u8; SIGNATURE_LEN];
    signature[..RANDOMNESS_LEN].copy_from_slice(&randomness);
    for (chain, (chunk, out)) in message_chunks
        .iter()
        .zip(signature[RANDOMNESS_LEN..].chunks_exact_mut(HASH_LEN))
        .enumerate()
    {
        let secret = chain_secret(seed, tweak, chain);
        out.copy_from_slice(&walk_chain(tweak, chain, 0, usize::from(*chunk), &secret));
    }
    (signature, attempts)
}

/// Recomputes the public key a signature corresponds to, or `None` if the
/// signature is malformed (its chunks do not hit the target sum).
pub fn recover_public_key(tweak: &KeyTweak, message: &[u8], signature: &Signature) -> Option<Hash24> {
    let mut randomness = [0u8; RANDOMNESS_LEN];
    randomness.copy_from_slice(&signature[..RANDOMNESS_LEN]);
    let (message_chunks, sum) = chunks(tweak, &randomness, &message_digest(message));
    if sum != TARGET_SUM {
        return None;
    }
    let mut ends = [[0u8; HASH_LEN]; CHAINS];
    for (chain, ((chunk, revealed), end)) in message_chunks
        .iter()
        .zip(signature[RANDOMNESS_LEN..].chunks_exact(HASH_LEN))
        .zip(ends.iter_mut())
        .enumerate()
    {
        let mut start = [0u8; HASH_LEN];
        start.copy_from_slice(revealed);
        let from = usize::from(*chunk);
        *end = walk_chain(tweak, chain, from, W - 1 - from, &start);
    }
    Some(compress_chain_ends(tweak, &ends))
}

/// Verifies a signature against a cached one-time public key. This is the
/// consensus hot path: validators hold each other's one-time keys.
pub fn verify(public_key: &Hash24, tweak: &KeyTweak, message: &[u8], signature: &Signature) -> bool {
    recover_public_key(tweak, message, signature).is_some_and(|recovered| recovered == *public_key)
}

/// Secret behind a zero-bit commitment. Revealing it is the "signature" on a
/// vote with no payload (skip, skip-fallback, final).
pub fn zero_bit_secret(seed: &[u8; 32], tweak: &KeyTweak) -> Hash24 {
    chain_secret(seed, tweak, 0xff)
}

pub fn zero_bit_commitment(tweak: &KeyTweak, secret: &Hash24) -> Hash24 {
    let mut input = [0u8; 1 + TWEAK_LEN + HASH_LEN];
    input[0] = TAG_COMMITMENT;
    input[1..1 + TWEAK_LEN].copy_from_slice(&tweak.0);
    input[1 + TWEAK_LEN..].copy_from_slice(secret);
    truncate(sha256_one_block(&input))
}

pub fn verify_zero_bit(commitment: &Hash24, tweak: &KeyTweak, revealed: &Hash24) -> bool {
    zero_bit_commitment(tweak, revealed) == *commitment
}

pub(crate) fn merkle_parent(left: &Hash24, right: &Hash24) -> Hash24 {
    let mut input = [0u8; 1 + 2 * HASH_LEN];
    input[0] = TAG_MERKLE;
    input[1..1 + HASH_LEN].copy_from_slice(left);
    input[1 + HASH_LEN..].copy_from_slice(right);
    truncate(sha256_one_block(&input))
}

/// All levels of a binary Merkle tree over `leaves`, padded with zero hashes
/// to a power of two. `levels[0]` is the padded leaf level; the last is the root.
pub(crate) fn merkle_levels(leaves: &[Hash24]) -> Vec<Vec<Hash24>> {
    let mut level = leaves.to_vec();
    level.resize(leaves.len().next_power_of_two(), [0u8; HASH_LEN]);
    let mut levels = vec![level];
    while levels.last().unwrap().len() > 1 {
        let next = levels
            .last()
            .unwrap()
            .chunks_exact(2)
            .map(|pair| merkle_parent(&pair[0], &pair[1]))
            .collect();
        levels.push(next);
    }
    levels
}

pub(crate) fn merkle_path(levels: &[Vec<Hash24>], mut index: usize) -> Vec<Hash24> {
    let mut path = Vec::with_capacity(levels.len() - 1);
    for level in &levels[..levels.len() - 1] {
        path.push(level[index ^ 1]);
        index /= 2;
    }
    path
}

/// The public half of one validator's Ax keys for one epoch: 13 one-time
/// public values per slot. Validators send this to each other before the
/// epoch; only [`Self::root`] goes on chain.
pub struct EpochPublicKeys {
    slots: usize,
    keys: Vec<Hash24>,
    slot_trees: Vec<Vec<Vec<Hash24>>>,
    top_tree: Vec<Vec<Hash24>>,
}

impl EpochPublicKeys {
    /// Derives every one-time public value for the epoch from `seed`.
    pub fn generate(seed: &[u8; 32], validator: &[u8; 32], epoch: u64, slots: usize) -> Self {
        let keys: Vec<Hash24> = (0..slots * KEYS_PER_SLOT)
            .into_par_iter()
            .map(|i| {
                let (slot, key) = (i / KEYS_PER_SLOT, i % KEYS_PER_SLOT);
                let tweak = KeyTweak::new(validator, epoch, slot as u32, key as u8);
                if key < FULL_KEYS_PER_SLOT {
                    public_key(seed, &tweak)
                } else {
                    zero_bit_commitment(&tweak, &zero_bit_secret(seed, &tweak))
                }
            })
            .collect();
        let slot_trees: Vec<_> = keys.par_chunks(KEYS_PER_SLOT).map(merkle_levels).collect();
        let slot_roots: Vec<Hash24> = slot_trees
            .iter()
            .map(|levels| levels.last().unwrap()[0])
            .collect();
        let top_tree = merkle_levels(&slot_roots);
        Self {
            slots,
            keys,
            slot_trees,
            top_tree,
        }
    }

    pub fn slots(&self) -> usize {
        self.slots
    }

    /// The one-time public value for (`slot`, `key`).
    pub fn key(&self, slot: usize, key: usize) -> &Hash24 {
        &self.keys[slot * KEYS_PER_SLOT + key]
    }

    /// Bytes each validator must send to every other validator per epoch.
    pub fn broadcast_len(&self) -> usize {
        self.keys.len() * HASH_LEN
    }

    /// The single value committed on chain for the epoch.
    pub fn root(&self) -> Hash24 {
        self.top_tree.last().unwrap()[0]
    }

    /// Merkle path from (`slot`, `key`) to the root, for verifiers that do
    /// not hold the full key set (light clients, bridges).
    pub fn path(&self, slot: usize, key: usize) -> Vec<Hash24> {
        let mut path = merkle_path(&self.slot_trees[slot], key);
        path.extend(merkle_path(&self.top_tree, slot));
        path
    }
}

/// Checks that `leaf` is the one-time public value for (`slot`, `key`) under
/// an on-chain epoch `root`.
pub fn verify_path(root: &Hash24, slot: usize, key: usize, leaf: &Hash24, path: &[Hash24]) -> bool {
    let slot_levels = KEYS_PER_SLOT.next_power_of_two().trailing_zeros() as usize;
    if path.len() < slot_levels || key >= KEYS_PER_SLOT {
        return false;
    }
    let mut node = *leaf;
    let mut index = key;
    for (level, sibling) in path.iter().enumerate() {
        if level == slot_levels {
            index = slot;
        }
        node = if index % 2 == 0 {
            merkle_parent(&node, sibling)
        } else {
            merkle_parent(sibling, &node)
        };
        index /= 2;
    }
    index == 0 && node == *root
}

#[cfg(test)]
mod tests {
    use super::*;

    const SEED: [u8; 32] = [7; 32];
    const VALIDATOR: [u8; 32] = [3; 32];

    #[test]
    fn sizes_match_the_paper() {
        assert_eq!(SIGNATURE_LEN, 952);
        assert_eq!(PUBLIC_KEY_LEN, 24);
        assert_eq!(ZERO_BIT_SIGNATURE_LEN, 24);
        // 13 * 18,000 * 24 B = 5.36 MiB of public values per validator per epoch.
        assert_eq!(KEYS_PER_SLOT * PAPER_EPOCH_SLOTS * HASH_LEN, 5_616_000);
    }

    #[test]
    fn one_block_sha256_matches_reference() {
        for len in [0usize, 1, 24, 39, 53, 55] {
            let input: Vec<u8> = (0..len as u8).collect();
            let expected: [u8; 32] = Sha256::digest(&input).into();
            assert_eq!(sha256_one_block(&input), expected);
        }
    }

    #[test]
    fn sign_and_verify() {
        let tweak = KeyTweak::new(&VALIDATOR, 5, 1234, 0);
        let pk = public_key(&SEED, &tweak);
        let (signature, _) = sign(&SEED, &tweak, b"notarize block abc");
        assert!(verify(&pk, &tweak, b"notarize block abc", &signature));
    }

    #[test]
    fn rejects_wrong_message_key_and_tampering() {
        let tweak = KeyTweak::new(&VALIDATOR, 5, 1234, 0);
        let pk = public_key(&SEED, &tweak);
        let (signature, _) = sign(&SEED, &tweak, b"notarize block abc");

        assert!(!verify(&pk, &tweak, b"notarize block xyz", &signature));

        let other_slot = KeyTweak::new(&VALIDATOR, 5, 1235, 0);
        assert!(!verify(&pk, &other_slot, b"notarize block abc", &signature));
        assert!(!verify(&public_key(&SEED, &other_slot), &tweak, b"notarize block abc", &signature));

        for position in [0, RANDOMNESS_LEN, SIGNATURE_LEN - 1] {
            let mut bad = signature;
            bad[position] ^= 1;
            assert!(!verify(&pk, &tweak, b"notarize block abc", &bad));
        }
    }

    #[test]
    fn verifier_work_is_fixed_by_the_target_sum() {
        let tweak = KeyTweak::new(&VALIDATOR, 1, 1, 1);
        let (signature, _) = sign(&SEED, &tweak, b"m");
        let mut randomness = [0u8; RANDOMNESS_LEN];
        randomness.copy_from_slice(&signature[..RANDOMNESS_LEN]);
        let (message_chunks, sum) = chunks(&tweak, &randomness, &message_digest(b"m"));
        assert_eq!(sum, TARGET_SUM);
        let verifier_steps: usize = message_chunks.iter().map(|c| W - 1 - usize::from(*c)).sum();
        assert_eq!(verifier_steps, CHAINS * (W - 1) - TARGET_SUM as usize); // 428
    }

    #[test]
    fn zero_bit_signature() {
        let tweak = KeyTweak::new(&VALIDATOR, 5, 1234, 9);
        let secret = zero_bit_secret(&SEED, &tweak);
        let commitment = zero_bit_commitment(&tweak, &secret);
        assert!(verify_zero_bit(&commitment, &tweak, &secret));
        let mut wrong = secret;
        wrong[0] ^= 1;
        assert!(!verify_zero_bit(&commitment, &tweak, &wrong));
        assert!(!verify_zero_bit(&commitment, &KeyTweak::new(&VALIDATOR, 5, 1234, 10), &secret));
    }

    #[test]
    fn epoch_tree_paths() {
        let slots = 50;
        let epoch = EpochPublicKeys::generate(&SEED, &VALIDATOR, 5, slots);
        assert_eq!(epoch.broadcast_len(), slots * KEYS_PER_SLOT * HASH_LEN);
        let root = epoch.root();
        for (slot, key) in [(0, 0), (17, 8), (49, 12), (31, 9)] {
            let path = epoch.path(slot, key);
            assert!(verify_path(&root, slot, key, epoch.key(slot, key), &path));
            assert!(!verify_path(&root, slot, (key + 1) % KEYS_PER_SLOT, epoch.key(slot, key), &path));
            assert!(!verify_path(&root, (slot + 1) % slots, key, epoch.key(slot, key), &path));
        }
        // A signature checked by an outside verifier: recover the key, then the path.
        let tweak = KeyTweak::new(&VALIDATOR, 5, 17, 0);
        let (signature, _) = sign(&SEED, &tweak, b"finalized block");
        let recovered = recover_public_key(&tweak, b"finalized block", &signature).unwrap();
        assert!(verify_path(&root, 17, 0, &recovered, &epoch.path(17, 0)));
    }

    #[test]
    fn paper_epoch_path_is_19_levels() {
        // ceil(log2 13) + ceil(log2 18,000) = 4 + 15, as in figure 15.
        let slot_levels = KEYS_PER_SLOT.next_power_of_two().trailing_zeros();
        let top_levels = PAPER_EPOCH_SLOTS.next_power_of_two().trailing_zeros();
        assert_eq!(slot_levels + top_levels, 19);
    }
}
