//! PoC: node identities are hashes of Falcon-512 public keys.
//!
//! Upstream a node's identity is an Ed25519 public key and everything a
//! node says in gossip carries a 64-byte signature that anyone can check
//! from the identity alone. In this fork the identity is the address of a
//! Falcon-512 public key (`solana_keypair::falcon`), so:
//!
//! * signatures are 666 bytes ([`NodeSignature`]);
//! * a receiver needs the 897-byte public key behind an identity before it
//!   can check anything that identity signed. A node announces its key in
//!   an [`IdentityKey`] record. That record needs no signature: the key
//!   either hashes to the identity or it does not. Key and signature
//!   together (1,563 bytes) do not fit one gossip packet (1,232 bytes),
//!   which is why keys travel on their own and are remembered
//!   ([`IdentityKeys`]).
//!
//! The Alpenglow white paper (v1.2, section 5.7) asks for post-quantum
//! authenticated channels but does not specify node identities or gossip;
//! this is this fork's design.

use {
    crate::crds_data::sanitize_wallclock,
    lazy_lru::LruCache,
    solana_keypair::Keypair,
    solana_pubkey::Pubkey,
    solana_sanitize::{Sanitize, SanitizeError},
    solana_signature::Signature,
    solana_signer::Signer,
    std::sync::{
        Arc, RwLock,
        atomic::{AtomicU64, Ordering},
    },
    wincode::{SchemaRead, SchemaWrite},
};

/// Length of a Falcon-512 public key.
pub const PUBLIC_KEY_LEN: usize = agave_pq_auth::FALCON_512_PUBLIC_KEY_LEN;
/// Length of a Falcon-512 signature.
pub const SIGNATURE_LEN: usize = agave_pq_auth::FALCON_512_SIGNATURE_LEN;
/// Bytes a [`NodeSignature`] takes on the wire: a length and the signature.
pub const SIGNATURE_WIRE_LEN: usize = 8 + SIGNATURE_LEN;
/// How much larger a signed gossip message is than it was with a 64-byte
/// signature. Size limits inherited from upstream shrink by this much.
pub(crate) const SIGNATURE_GROWTH: usize = SIGNATURE_WIRE_LEN - 64;

/// Domain separation strings, one per kind of signed message.
pub mod domain {
    pub const CRDS: &[u8] = b"agave-gossip-crds-v1";
    pub const PING: &[u8] = b"agave-ping-v1";
    pub const PONG: &[u8] = b"agave-pong-v1";
    pub const PRUNE: &[u8] = b"agave-gossip-prune-v1";
    pub const REPAIR: &[u8] = b"agave-repair-request-v1";
}

/// Only gossip's own unit tests, inherited from upstream, are built with
/// this: they create nodes with Ed25519 key pairs and sign with them. No
/// other build accepts such a signature.
pub const LEGACY_ED25519_ALLOWED: bool = cfg!(feature = "legacy-ed25519-for-tests");

/// PoC counters, read by tests.
pub static SIGNATURES_VERIFIED: AtomicU64 = AtomicU64::new(0);
pub static SIGNATURES_REJECTED: AtomicU64 = AtomicU64::new(0);
/// Signed messages dropped because the signer's key was not known yet.
pub static SIGNERS_WITHOUT_KEY: AtomicU64 = AtomicU64::new(0);
pub static KEYS_LEARNED: AtomicU64 = AtomicU64::new(0);
pub static INTRODUCTIONS_SENT: AtomicU64 = AtomicU64::new(0);
/// Messages set aside until their signer's key arrives, and how many of
/// them were verified after all.
pub static MESSAGES_HELD_FOR_KEY: AtomicU64 = AtomicU64::new(0);
pub static HELD_MESSAGES_VERIFIED: AtomicU64 = AtomicU64::new(0);
/// Keys asked for by name from the peer that delivered something signed
/// with them, and keys sent in answer to such a request.
pub static KEYS_REQUESTED: AtomicU64 = AtomicU64::new(0);
pub static KEY_REQUESTS_ANSWERED: AtomicU64 = AtomicU64::new(0);

/// A node's signature: Falcon-512, or empty where none is needed.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, SchemaRead, SchemaWrite)]
pub struct NodeSignature(Vec<u8>);

impl NodeSignature {
    /// Signs `message` under `domain` with the node's identity key.
    pub fn new(keypair: &Keypair, domain: &[u8], message: &[u8]) -> Self {
        match keypair.falcon() {
            Some(falcon) => Self(falcon.sign(domain, message)),
            // Not a node identity of this fork. Only accepted by builds
            // with LEGACY_ED25519_ALLOWED.
            None => Self(keypair.sign_message(message).as_ref().to_vec()),
        }
    }

    /// A signature as received in bytes.
    pub fn from_bytes(bytes: &[u8]) -> Self {
        Self(bytes.to_vec())
    }

    /// The empty signature, for records that prove themselves.
    pub fn none() -> Self {
        Self(Vec::new())
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// True if checking this signature takes the signer's Falcon key.
    pub(crate) fn needs_key(&self) -> bool {
        self.0.len() == SIGNATURE_LEN
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Checks the signature with a key that the caller knows hashes to the
    /// signer's identity.
    pub fn verify_with_key(&self, public_key: &[u8], domain: &[u8], message: &[u8]) -> bool {
        agave_pq_auth::verify_falcon(public_key, domain, message, &self.0)
    }

    fn verify_legacy(&self, signer: &Pubkey, message: &[u8]) -> bool {
        LEGACY_ED25519_ALLOWED
            && Signature::try_from(self.0.as_slice())
                .is_ok_and(|signature| signature.verify(signer.as_ref(), message))
    }

    /// Eight bytes that are uniformly random for a real signature, used to
    /// sample messages for metrics. (A Falcon signature starts with a fixed
    /// header byte followed by a random nonce.)
    pub(crate) fn sample_bytes(&self) -> Option<[u8; 8]> {
        self.0.get(1..9)?.try_into().ok()
    }
}

impl Sanitize for NodeSignature {
    fn sanitize(&self) -> Result<(), SanitizeError> {
        match self.0.len() {
            0 | SIGNATURE_LEN => Ok(()),
            64 if LEGACY_ED25519_ALLOWED => Ok(()),
            _ => Err(SanitizeError::InvalidValue),
        }
    }
}

/// The address a Falcon-512 public key hashes to.
pub fn address_of(public_key: &[u8]) -> Pubkey {
    agave_pq_auth::derive_address(agave_pq_auth::SCHEME_FALCON_512, public_key)
}

/// A node's announcement of the public key behind its identity.
#[derive(Clone, Debug, PartialEq, Eq, SchemaRead, SchemaWrite)]
pub struct IdentityKey {
    pub(crate) from: Pubkey,
    pub(crate) wallclock: u64,
    public_key: Vec<u8>,
}

impl IdentityKey {
    /// The announcement for `keypair`; `None` if it is not a Falcon pair.
    pub fn new(keypair: &Keypair, wallclock: u64) -> Option<Self> {
        Some(Self {
            from: keypair.pubkey(),
            wallclock,
            public_key: keypair.falcon()?.public_key().to_vec(),
        })
    }

    /// The announcement of a key somebody else holds, by a node that has
    /// learned it. Proves itself like any other.
    pub fn from_public_key(node: Pubkey, wallclock: u64, public_key: &[u8]) -> Self {
        Self {
            from: node,
            wallclock,
            public_key: public_key.to_vec(),
        }
    }

    pub fn from(&self) -> &Pubkey {
        &self.from
    }

    pub fn public_key(&self) -> &[u8] {
        &self.public_key
    }

    /// New random announcement for tests and benchmarks: a real key.
    pub(crate) fn new_rand(wallclock: u64) -> Self {
        Self::new(&Keypair::new_falcon(), wallclock).unwrap()
    }
}

impl Sanitize for IdentityKey {
    /// The check that makes the record trustworthy without a signature.
    fn sanitize(&self) -> Result<(), SanitizeError> {
        sanitize_wallclock(self.wallclock)?;
        if self.public_key.len() != PUBLIC_KEY_LEN || address_of(&self.public_key) != self.from {
            return Err(SanitizeError::InvalidValue);
        }
        Ok(())
    }
}

/// How many announced keys that have not verified a signature yet are kept.
const ANNOUNCED_CAPACITY: usize = 4096;

/// The public keys a node has learned, by identity.
///
/// Announcing a key costs nothing (any 897 bytes hash to some identity), so
/// announced keys sit in a small cache of their own and cannot push out the
/// keys of nodes that have signed something valid: a key moves to the
/// larger cache the first time a signature verifies with it.
pub struct IdentityKeys {
    proven: RwLock<LruCache<Pubkey, Arc<Vec<u8>>>>,
    announced: RwLock<LruCache<Pubkey, Arc<Vec<u8>>>>,
}

impl Default for IdentityKeys {
    fn default() -> Self {
        Self::new(crate::cluster_info::CRDS_UNIQUE_PUBKEY_CAPACITY)
    }
}

impl IdentityKeys {
    pub fn new(capacity: usize) -> Self {
        Self {
            proven: RwLock::new(LruCache::new(capacity)),
            announced: RwLock::new(LruCache::new(ANNOUNCED_CAPACITY)),
        }
    }

    /// Remembers `public_key` if it is the key behind `node`. Returns
    /// whether it is.
    pub fn learn(&self, node: &Pubkey, public_key: &[u8]) -> bool {
        if self.get(node).is_some() {
            return true;
        }
        if public_key.len() != PUBLIC_KEY_LEN || address_of(public_key) != *node {
            return false;
        }
        self.announced
            .write()
            .unwrap()
            .put(*node, Arc::new(public_key.to_vec()));
        KEYS_LEARNED.fetch_add(1, Ordering::Relaxed);
        true
    }

    /// Remembers a key the caller has already checked against `node` (the
    /// record carrying it passed `sanitize`).
    pub(crate) fn learn_checked(&self, key: &IdentityKey) {
        if self.get(&key.from).is_none() {
            self.announced
                .write()
                .unwrap()
                .put(key.from, Arc::new(key.public_key.clone()));
            KEYS_LEARNED.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Remembers this node's own key, or a peer's whose key pair is at hand
    /// (tests).
    pub fn learn_keypair(&self, keypair: &Keypair) {
        if let Some(falcon) = keypair.falcon() {
            self.proven
                .write()
                .unwrap()
                .put(keypair.pubkey(), Arc::new(falcon.public_key().to_vec()));
        }
    }

    /// The public key behind `node`, if it has been learned.
    pub fn get(&self, node: &Pubkey) -> Option<Arc<Vec<u8>>> {
        if let Some(key) = self.proven.read().unwrap().get(node) {
            return Some(key.clone());
        }
        self.announced.read().unwrap().get(node).cloned()
    }

    fn mark_proven(&self, node: &Pubkey, key: Arc<Vec<u8>>) {
        if self.proven.read().unwrap().get(node).is_none() {
            self.proven.write().unwrap().put(*node, key);
        }
    }

    /// Checks `signature` by `signer` over `message` under `domain`. False
    /// also when the signer's key is not known.
    pub fn verify(
        &self,
        signer: &Pubkey,
        domain: &[u8],
        message: &[u8],
        signature: &NodeSignature,
    ) -> bool {
        if signature.as_bytes().len() != SIGNATURE_LEN {
            let verified = signature.verify_legacy(signer, message);
            if !verified {
                SIGNATURES_REJECTED.fetch_add(1, Ordering::Relaxed);
            }
            return verified;
        }
        let Some(key) = self.get(signer) else {
            SIGNERS_WITHOUT_KEY.fetch_add(1, Ordering::Relaxed);
            return false;
        };
        if signature.verify_with_key(&key, domain, message) {
            self.mark_proven(signer, key);
            SIGNATURES_VERIFIED.fetch_add(1, Ordering::Relaxed);
            true
        } else {
            SIGNATURES_REJECTED.fetch_add(1, Ordering::Relaxed);
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_identity_key_proves_itself() {
        let keypair = Keypair::new_falcon();
        let key = IdentityKey::new(&keypair, 1).unwrap();
        assert_eq!(key.sanitize(), Ok(()));
        assert_eq!(address_of(key.public_key()), keypair.pubkey());
        // Somebody else's key under this identity is refused.
        let mut forged = IdentityKey::new(&Keypair::new_falcon(), 1).unwrap();
        forged.from = keypair.pubkey();
        assert_eq!(forged.sanitize(), Err(SanitizeError::InvalidValue));
        let mut truncated = key.clone();
        truncated.public_key.pop();
        assert_eq!(truncated.sanitize(), Err(SanitizeError::InvalidValue));
        // An Ed25519 pair has no key to announce.
        assert!(IdentityKey::new(&Keypair::new(), 1).is_none());
        // 897 bytes of key and a little framing: one packet, but with a
        // signature it would not be.
        let size = wincode::serialized_size(&key).unwrap() as usize;
        assert_eq!(size, 32 + 8 + 8 + PUBLIC_KEY_LEN);
        assert!(size < solana_packet::PACKET_DATA_SIZE);
        assert!(size + SIGNATURE_LEN > solana_packet::PACKET_DATA_SIZE);
    }

    #[test]
    fn test_signatures_need_the_signers_key() {
        let keypair = Keypair::new_falcon();
        let node = keypair.pubkey();
        let signature = NodeSignature::new(&keypair, domain::CRDS, b"message");
        assert_eq!(signature.as_bytes().len(), SIGNATURE_LEN);
        assert_eq!(signature.sanitize(), Ok(()));
        let keys = IdentityKeys::new(8);
        // Unknown signer: nothing can be checked.
        assert!(!keys.verify(&node, domain::CRDS, b"message", &signature));
        // A key that does not hash to the node is not learned.
        let other = Keypair::new_falcon();
        assert!(!keys.learn(&node, other.falcon().unwrap().public_key()));
        assert!(keys.get(&node).is_none());
        assert!(keys.learn(&node, keypair.falcon().unwrap().public_key()));
        assert!(keys.verify(&node, domain::CRDS, b"message", &signature));
        // Other message, other domain, other signer.
        assert!(!keys.verify(&node, domain::CRDS, b"massage", &signature));
        assert!(!keys.verify(&node, domain::PING, b"message", &signature));
        keys.learn_keypair(&other);
        assert!(!keys.verify(&other.pubkey(), domain::CRDS, b"message", &signature));
        // Nothing else has the shape of a signature.
        assert!(!keys.verify(&node, domain::CRDS, b"message", &NodeSignature::none()));
        assert_eq!(
            NodeSignature(vec![0; SIGNATURE_LEN + 1]).sanitize(),
            Err(SanitizeError::InvalidValue)
        );
    }

    #[test]
    fn test_announced_keys_cannot_evict_proven_ones() {
        let keys = IdentityKeys::new(4);
        let keypair = Keypair::new_falcon();
        let node = keypair.pubkey();
        assert!(keys.learn(&node, keypair.falcon().unwrap().public_key()));
        let signature = NodeSignature::new(&keypair, domain::PONG, b"hash");
        assert!(keys.verify(&node, domain::PONG, b"hash", &signature));
        // A flood of announcements, far more than the cache for them holds.
        // Any 897 bytes are a valid announcement for the identity they hash to.
        for k in 0..(ANNOUNCED_CAPACITY as u32 + 10) {
            let mut junk = vec![7u8; PUBLIC_KEY_LEN];
            junk[..4].copy_from_slice(&k.to_le_bytes());
            assert!(keys.learn(&address_of(&junk), &junk));
        }
        assert!(keys.get(&node).is_some());
        assert!(keys.verify(&node, domain::PONG, b"hash", &signature));
    }
}
