use {
    crate::identity::IdentityKeys,
    lazy_lru::LruCache,
    solana_hash::Hash,
    std::sync::{Arc, RwLock},
};

/// Bundles the two caches consulted on the gossip signature-verification path:
/// `keys` holds the Falcon-512 public key learned for each node identity
/// (PoC; upstream memoised decompressed Ed25519 points here), and
/// `verified_values` short-circuits sigverify entirely for CrdsValue hashes that
/// were already verified.
pub(crate) struct SigVerifyCache {
    pub(crate) keys: Arc<IdentityKeys>,
    pub(crate) verified_values: VerifiedCrdsCache,
}

impl SigVerifyCache {
    pub(crate) fn new() -> Self {
        Self {
            keys: Arc::new(IdentityKeys::default()),
            verified_values: VerifiedCrdsCache::new(),
        }
    }
}

/// Benchmarks show no meaningful improvements beyond this value.
const CAPACITY: usize = 16384;

/// LRU of CrdsValue hashes whose signature has already been verified,
/// letting duplicate gossip floods skip sigverify. Keyed by the CrdsValue hash
/// (`sha256(signature || serialized_data)`), so a hit guarantees identical bytes.
/// Insert only after a successful verification.
pub(crate) struct VerifiedCrdsCache {
    cache: RwLock<LruCache<Hash, ()>>,
}

impl VerifiedCrdsCache {
    pub(crate) fn new() -> Self {
        Self {
            cache: RwLock::new(LruCache::new(CAPACITY)),
        }
    }

    /// Returns true if a CrdsValue with this hash has already been verified
    /// (modulo LRU eviction).
    pub(crate) fn contains(&self, hash: &Hash) -> bool {
        self.cache.read().unwrap().get(hash).is_some()
    }

    /// Marks `hash` as verified. Call only after the surrounding signature has
    /// actually verified — see the struct-level note on insertion policy.
    pub(crate) fn insert(&self, hash: Hash) {
        self.cache.write().unwrap().put(hash, ());
    }
}
