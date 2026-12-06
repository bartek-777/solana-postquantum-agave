//! Authentication of block fragments (shreds) between nodes.
//!
//! PoC, after the Alpenglow white paper v1.2, section 5.3: shreds
//! carry no leader signature. Instead "nodes rely on symmetric
//! authentication to only store shreds forwarded by valid relays", and a
//! block is tied to its leader by the block commitment, the leader's own
//! hash-based vote for it. The paper's transport is "UDP with a pair-wise
//! message authentication code (MAC)", with keys from a key exchange.
//!
//! Here: the 64 bytes at the start of a shred, which upstream hold the
//! leader's Ed25519 signature, carry on the wire
//!
//! ```text
//! | 32-byte MAC tag | 32-byte identity of the sending node |
//! ```
//!
//! The tag is a keyed BLAKE3 hash of the shred's Merkle root (which covers
//! the rest of the shred, as the leader's signature did) under the key the
//! sender shares with that one recipient; see
//! `agave_votor_transport::fragment_keys`. Every hop makes its own tag:
//! the leader for the nodes it sends to, each forwarding node for its
//! children, a repair peer for the node that asked. The receiver checks the
//! tag, then blanks the field, so a stored shred is the same whoever
//! delivered it.
//!
//! The leader's signature is still computed when a block is shredded (the
//! shredder is unchanged) but it never leaves the leader and nobody checks
//! it.

use {
    agave_votor_transport::fragment_keys::{FragmentKey, FragmentKeys, fragment_keys_for},
    solana_hash::Hash,
    solana_ledger::shred,
    solana_perf::packet::PacketBatch,
    solana_pubkey::Pubkey,
    std::sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

/// PoC: counters across all nodes in this process.
/// Shreds accepted because their tag verified.
pub static FRAGMENTS_AUTHENTICATED: AtomicU64 = AtomicU64::new(0);
/// Shreds dropped: the sender named in the field shares no key with us.
pub static FRAGMENTS_FROM_UNKNOWN_SENDER: AtomicU64 = AtomicU64::new(0);
/// Shreds dropped: we share a key with the sender but the tag is wrong.
pub static FRAGMENTS_WITH_BAD_TAG: AtomicU64 = AtomicU64::new(0);
/// Shreds dropped: the tag is right, but the sender is neither the slot's
/// leader nor this node's parent in the dissemination tree for that shred.
pub static FRAGMENTS_FROM_WRONG_SENDER: AtomicU64 = AtomicU64::new(0);
/// Shreds sent with a tag for their recipient.
pub static FRAGMENTS_SENT: AtomicU64 = AtomicU64::new(0);
/// Shreds not sent because we have no key for the recipient yet.
pub static FRAGMENTS_NOT_SENT_NO_KEY: AtomicU64 = AtomicU64::new(0);

const TAG_DOMAIN: &[u8] = b"agave-fragment-mac-v1";

fn tag(key: &FragmentKey, merkle_root: &Hash) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_keyed(key);
    hasher.update(TAG_DOMAIN);
    hasher.update(merkle_root.as_ref());
    *hasher.finalize().as_bytes()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rejected {
    /// Not a shred this node can parse.
    Malformed,
    /// The sender shares no fragment key with this node.
    UnknownSender,
    /// No key shared with the sender produces this tag.
    BadTag,
}

/// One node's view of the fragment keys it shares with its peers.
pub struct FragmentAuth {
    me: Pubkey,
    keys: Arc<FragmentKeys>,
}

impl FragmentAuth {
    /// For the node with identity `me`.
    pub fn new(me: Pubkey) -> Self {
        Self {
            me,
            keys: fragment_keys_for(&me),
        }
    }

    #[cfg(test)]
    pub fn new_with_keys(me: Pubkey, keys: Arc<FragmentKeys>) -> Self {
        Self { me, keys }
    }

    /// A copy of `shred` to send to `recipient`, carrying this node's tag
    /// for it. `None` if there is no key for that node yet (no
    /// authenticated connection) or the shred does not parse.
    pub fn seal(&self, shred: &[u8], recipient: &Pubkey) -> Option<Vec<u8>> {
        let Some(key) = self.keys.send_key(recipient) else {
            FRAGMENTS_NOT_SENT_NO_KEY.fetch_add(1, Ordering::Relaxed);
            return None;
        };
        let merkle_root = shred::layout::get_merkle_root(shred)?;
        let mut sealed = shred.to_vec();
        shred::layout::set_fragment_auth(&mut sealed, &tag(&key, &merkle_root), &self.me)?;
        FRAGMENTS_SENT.fetch_add(1, Ordering::Relaxed);
        Some(sealed)
    }

    /// Seals every shred in a batch of repair responses for `recipient`.
    /// Packets that cannot be sealed are left as they are; the recipient
    /// will drop them.
    pub fn seal_packets(&self, batch: &mut PacketBatch, recipient: &Pubkey) {
        let Some(key) = self.keys.send_key(recipient) else {
            FRAGMENTS_NOT_SENT_NO_KEY.fetch_add(batch.len() as u64, Ordering::Relaxed);
            return;
        };
        for mut packet in batch.iter_mut() {
            let me = self.me;
            let sealed = shred::layout::with_shred_mut(&mut packet, |shred| {
                shred::layout::get_merkle_root(shred)
                    .and_then(|root| shred::layout::set_fragment_auth(shred, &tag(&key, &root), &me))
                    .is_some()
            });
            if matches!(sealed, Ok(true)) {
                FRAGMENTS_SENT.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    /// Checks the tag on a received shred. Returns the node that sent it.
    pub fn verify(&self, shred: &[u8]) -> Result<Pubkey, Rejected> {
        let (received, sender) = shred::layout::get_fragment_auth(shred).ok_or(Rejected::Malformed)?;
        let merkle_root = shred::layout::get_merkle_root(shred).ok_or(Rejected::Malformed)?;
        let mut known_sender = false;
        let valid = self.keys.any_receive_key(&sender, |key| {
            known_sender = true;
            // Constant-time comparison of the tags.
            blake3::Hash::from(tag(key, &merkle_root)) == blake3::Hash::from(received)
        });
        if valid {
            FRAGMENTS_AUTHENTICATED.fetch_add(1, Ordering::Relaxed);
            Ok(sender)
        } else if known_sender {
            FRAGMENTS_WITH_BAD_TAG.fetch_add(1, Ordering::Relaxed);
            Err(Rejected::BadTag)
        } else {
            FRAGMENTS_FROM_UNKNOWN_SENDER.fetch_add(1, Ordering::Relaxed);
            Err(Rejected::UnknownSender)
        }
    }
}

#[cfg(test)]
mod tests {
    use {
        super::*,
        solana_entry::entry::Entry,
        solana_keypair::Keypair,
        solana_ledger::shred::{ProcessShredsStats, ReedSolomonCache, Shredder},
        solana_signer::Signer,
    };

    fn shreds(slot: u64) -> Vec<Vec<u8>> {
        let leader = Keypair::new();
        let shredder = Shredder::new(slot, slot - 1, 0, 0).unwrap();
        let entries = vec![Entry::new(&Hash::new_unique(), 1, vec![])];
        let (data, coding) = shredder.entries_to_merkle_shreds_for_tests(
            &leader,
            &entries,
            true,
            Hash::new_unique(),
            0,
            0,
            &ReedSolomonCache::default(),
            &mut ProcessShredsStats::default(),
        );
        data.iter()
            .chain(&coding)
            .map(|shred| shred.payload().to_vec())
            .collect()
    }

    #[test]
    fn a_tag_is_good_for_one_sender_one_recipient_and_one_shred() {
        let (alice, bob, carol) = (Pubkey::new_unique(), Pubkey::new_unique(), Pubkey::new_unique());
        let key_for = |fill: u8| [fill; 32];
        let keys = |send: &[(Pubkey, u8)], receive: &[(Pubkey, u8)]| {
            let keys = Arc::new(FragmentKeys::default());
            for (peer, fill) in send {
                keys.set_send_key(*peer, key_for(*fill));
            }
            for (peer, fill) in receive {
                keys.add_receive_key(*peer, 1, key_for(*fill));
            }
            keys
        };
        // Alice sends to Bob with key 1 and to Carol with key 2.
        let alice_auth = FragmentAuth::new_with_keys(alice, keys(&[(bob, 1), (carol, 2)], &[]));
        let bob_auth = FragmentAuth::new_with_keys(bob, keys(&[], &[(alice, 1)]));
        let carol_auth = FragmentAuth::new_with_keys(carol, keys(&[], &[(alice, 2)]));
        let shreds = shreds(5);
        assert!(shreds.len() >= 2);

        for shred in &shreds {
            let for_bob = alice_auth.seal(shred, &bob).unwrap();
            // Only the 64-byte field differs from the original.
            assert_eq!(for_bob.len(), shred.len());
            assert_eq!(for_bob[64..], shred[64..]);
            assert_eq!(bob_auth.verify(&for_bob), Ok(alice));
            // The same packet is no good at another node.
            assert_eq!(carol_auth.verify(&for_bob), Err(Rejected::BadTag));
            assert_eq!(carol_auth.verify(&alice_auth.seal(shred, &carol).unwrap()), Ok(alice));
            // The leader's signature (the original field) is not a tag.
            assert_ne!(bob_auth.verify(shred), Ok(alice));
        }
        // The tag covers the Merkle root of the shred's erasure batch, as
        // the leader's signature did: it does not carry over to a shred of
        // another batch, and any change to a shred's contents breaks it.
        let mut swapped = self::shreds(6)[0].clone();
        swapped[..64].copy_from_slice(&alice_auth.seal(&shreds[0], &bob).unwrap()[..64]);
        assert_eq!(bob_auth.verify(&swapped), Err(Rejected::BadTag));
        // (Byte 100 is in the shred's data. The trailing bytes of the last
        // batch of a slot are a per-hop retransmitter signature, which the
        // Merkle root does not cover.)
        let mut altered = alice_auth.seal(&shreds[0], &bob).unwrap();
        altered[100] ^= 1;
        assert_eq!(bob_auth.verify(&altered), Err(Rejected::BadTag));
        // Naming another sender does not help, and neither does a sender
        // the recipient has no connection from.
        let mut renamed = alice_auth.seal(&shreds[0], &bob).unwrap();
        renamed[32..64].copy_from_slice(carol.as_ref());
        assert_eq!(bob_auth.verify(&renamed), Err(Rejected::UnknownSender));
        let stranger = FragmentAuth::new_with_keys(carol, keys(&[(bob, 9)], &[]));
        assert_eq!(
            bob_auth.verify(&stranger.seal(&shreds[0], &bob).unwrap()),
            Err(Rejected::UnknownSender)
        );
        // Without a key for the recipient nothing is sent.
        assert_eq!(bob_auth.seal(&shreds[0], &alice), None);
        assert_eq!(bob_auth.verify(&[0u8; 10]), Err(Rejected::Malformed));
    }
}
