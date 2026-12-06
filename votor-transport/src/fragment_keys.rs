//! Symmetric keys for authenticating block fragments between nodes.
//!
//! PoC. Alpenglow white paper v1.2: messages are sent over "UDP with
//! authentication, so either QUIC-UDP or UDP with a pair-wise message
//! authentication code (MAC). The symmetric keys used for this purpose are
//! derived with a key exchange protocol using the public keys" (section 1),
//! and for the post-quantum case "nodes rely on symmetric authentication to only store
//! shreds forwarded by valid relays" (section 5.3).
//!
//! Every connection of this transport already is such a key exchange: the
//! keys come from ML-KEM-768, and the connecting node proves its identity
//! with its post-quantum channel key. So each connection also yields one
//! 32-byte key, taken from the TLS exporter, for block fragments that the
//! connecting node sends to the accepting node over plain UDP. Block
//! dissemination looks the keys up here.

use {
    solana_pubkey::Pubkey,
    std::{
        collections::HashMap,
        sync::{Arc, LazyLock, Mutex, RwLock},
    },
};

pub const FRAGMENT_KEY_LEN: usize = 32;
pub type FragmentKey = [u8; FRAGMENT_KEY_LEN];

/// Label for the TLS exporter both ends of a connection compute.
pub(crate) const FRAGMENT_KEY_EXPORTER_LABEL: &[u8] = b"EXPORTER-agave-fragment-mac-v1";

/// The fragment keys one node shares with its peers.
#[derive(Default)]
pub struct FragmentKeys {
    /// Peer -> key for fragments we send to it (our live outbound connection).
    send: RwLock<HashMap<Pubkey, FragmentKey>>,
    /// Peer -> keys for fragments it sends to us: one per live inbound
    /// connection on which it proved its channel key.
    receive: RwLock<HashMap<Pubkey, Vec<(usize, FragmentKey)>>>,
}

impl FragmentKeys {
    /// The key to authenticate a fragment sent to `peer`, if we have a
    /// connection to it.
    pub fn send_key(&self, peer: &Pubkey) -> Option<FragmentKey> {
        self.send.read().unwrap().get(peer).copied()
    }

    /// Runs `check` on each key `peer` may be using for fragments it sends
    /// us, until one returns true.
    pub fn any_receive_key(&self, peer: &Pubkey, mut check: impl FnMut(&FragmentKey) -> bool) -> bool {
        self.receive
            .read()
            .unwrap()
            .get(peer)
            .is_some_and(|keys| keys.iter().any(|(_, key)| check(key)))
    }

    /// Number of peers we hold a send key and a receive key for.
    pub fn len(&self) -> (usize, usize) {
        (
            self.send.read().unwrap().len(),
            self.receive.read().unwrap().len(),
        )
    }

    pub fn set_send_key(&self, peer: Pubkey, key: FragmentKey) {
        self.send.write().unwrap().insert(peer, key);
    }

    /// Forgets the send key for `peer`: its connection is gone, and a
    /// fragment sealed with the old key would only be dropped at the peer.
    pub fn remove_send_key(&self, peer: &Pubkey) {
        self.send.write().unwrap().remove(peer);
    }

    /// Forgets every send key (the node's outbound side shut down or
    /// changed identity).
    pub fn clear_send_keys(&self) {
        self.send.write().unwrap().clear();
    }

    /// Forgets every receive key (the node's inbound side shut down or
    /// changed identity).
    pub fn clear_receive_keys(&self) {
        self.receive.write().unwrap().clear();
    }

    pub fn add_receive_key(&self, peer: Pubkey, connection_id: usize, key: FragmentKey) {
        self.receive
            .write()
            .unwrap()
            .entry(peer)
            .or_default()
            .push((connection_id, key));
    }

    pub fn remove_receive_key(&self, peer: &Pubkey, connection_id: usize) {
        let mut receive = self.receive.write().unwrap();
        if let Some(keys) = receive.get_mut(peer) {
            keys.retain(|(id, _)| *id != connection_id);
            if keys.is_empty() {
                receive.remove(peer);
            }
        }
    }
}

/// The fragment keys of the node with identity `node`. PoC shortcut: a
/// registry keyed by node identity, so the block dissemination stages can
/// reach the keys without a handle being passed through the validator
/// (tests run several validators in one process).
pub fn fragment_keys_for(node: &Pubkey) -> Arc<FragmentKeys> {
    static REGISTRY: LazyLock<Mutex<HashMap<Pubkey, Arc<FragmentKeys>>>> =
        LazyLock::new(Default::default);
    REGISTRY.lock().unwrap().entry(*node).or_default().clone()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_follow_connections() {
        let keys = FragmentKeys::default();
        let peer = Pubkey::new_unique();
        assert_eq!(keys.send_key(&peer), None);
        assert!(!keys.any_receive_key(&peer, |_| true));

        keys.set_send_key(peer, [1; 32]);
        keys.set_send_key(peer, [2; 32]);
        assert_eq!(keys.send_key(&peer), Some([2; 32]));

        // Two inbound connections from the same peer may overlap briefly.
        keys.add_receive_key(peer, 10, [3; 32]);
        keys.add_receive_key(peer, 11, [4; 32]);
        assert!(keys.any_receive_key(&peer, |key| *key == [4; 32]));
        keys.remove_receive_key(&peer, 11);
        assert!(!keys.any_receive_key(&peer, |key| *key == [4; 32]));
        assert!(keys.any_receive_key(&peer, |key| *key == [3; 32]));
        keys.remove_receive_key(&peer, 10);
        assert_eq!(keys.len(), (1, 0));

        // Registries are per node.
        let (a, b) = (Pubkey::new_unique(), Pubkey::new_unique());
        fragment_keys_for(&a).set_send_key(peer, [9; 32]);
        assert_eq!(fragment_keys_for(&a).send_key(&peer), Some([9; 32]));
        assert_eq!(fragment_keys_for(&b).send_key(&peer), None);
    }
}
