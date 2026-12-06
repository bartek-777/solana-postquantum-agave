//! PoC: Falcon-512 key pairs whose address is the hash of the public key.
//!
//! In this fork a node's identity is not an Ed25519 public key. It is the
//! address of a Falcon-512 public key, computed the way the fork computes
//! the address of any post-quantum account (Alpenglow white paper v1.2,
//! section 5.7: "the public key can be mapped into the same key space by
//! feeding it through a 256-bit hash function"):
//!
//! ```text
//! address = SHA-256("solana-pq-address-v1" | scheme (1 = Falcon-512) | public key)
//! ```
//!
//! A key pair is stored as 32 secret seed bytes followed by the 32 address
//! bytes, the same 64 bytes a key file always held, so key files and the
//! code that passes key pairs around keep their shape. The Falcon key pair
//! is generated from the seed deterministically.
//!
//! A Falcon signature (666 bytes) does not fit the 64-byte `Signature`
//! type. Code that authenticates a node uses [`FalconIdentity::sign`] and
//! [`FALCON_SIGNATURE_LEN`]-byte signatures instead.

use {
    fn_dsa_comm::{CryptoRng, DomainContext, RngCore, RngError, HASH_ID_RAW},
    fn_dsa_kgen::{KeyPairGenerator, KeyPairGeneratorStandard},
    fn_dsa_sign::{SigningKey, SigningKeyStandard},
    sha2::{Digest, Sha256},
    zeroize::Zeroizing,
};

/// log2 of the Falcon-512 degree.
pub const FALCON_LOGN: u32 = 9;
/// Length of a Falcon-512 public key: 897 bytes.
pub const FALCON_PUBLIC_KEY_LEN: usize = fn_dsa_comm::vrfy_key_size(FALCON_LOGN);
/// Length of a Falcon-512 signature in the fixed-size encoding: 666 bytes.
pub const FALCON_SIGNATURE_LEN: usize = fn_dsa_comm::signature_size(FALCON_LOGN);
/// Length of an encoded Falcon-512 signing key.
pub const FALCON_SIGNING_KEY_LEN: usize = fn_dsa_comm::sign_key_size(FALCON_LOGN);

/// Scheme byte of Falcon-512 in an address. Must match `agave-pq-auth`.
pub const SCHEME_FALCON_512: u8 = 1;
const ADDRESS_TAG: &[u8] = b"solana-pq-address-v1";

/// The address of a Falcon-512 public key. Must match
/// `agave_pq_auth::derive_address(SCHEME_FALCON_512, ..)`.
pub fn falcon_address(public_key: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(ADDRESS_TAG);
    hasher.update([SCHEME_FALCON_512]);
    hasher.update(public_key);
    hasher.finalize().into()
}

/// SHA-256 in counter mode over a seed: the same seed always yields the
/// same key pair.
struct SeededRng {
    seed: Zeroizing<[u8; 32]>,
    counter: u64,
    block: Zeroizing<[u8; 32]>,
    used: usize,
}

impl RngCore for SeededRng {
    fn next_u32(&mut self) -> u32 {
        let mut bytes = [0u8; 4];
        self.fill_bytes(&mut bytes);
        u32::from_le_bytes(bytes)
    }

    fn next_u64(&mut self) -> u64 {
        let mut bytes = [0u8; 8];
        self.fill_bytes(&mut bytes);
        u64::from_le_bytes(bytes)
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        for byte in dest {
            if self.used == self.block.len() {
                let mut hasher = Sha256::new();
                hasher.update(b"solana-pq-identity-keygen-v1");
                hasher.update(*self.seed);
                hasher.update(self.counter.to_le_bytes());
                *self.block = hasher.finalize().into();
                self.counter += 1;
                self.used = 0;
            }
            *byte = self.block[self.used];
            self.used += 1;
        }
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), RngError> {
        self.fill_bytes(dest);
        Ok(())
    }
}

impl CryptoRng for SeededRng {}

/// A Falcon-512 key pair generated from a 32-byte seed.
pub struct FalconIdentity {
    seed: Zeroizing<[u8; 32]>,
    signing_key: Zeroizing<Vec<u8>>,
    public_key: Vec<u8>,
    address: [u8; 32],
}

impl FalconIdentity {
    /// Generates the key pair of `seed`. Takes a few milliseconds.
    pub fn from_seed(seed: [u8; 32]) -> Self {
        let mut rng = SeededRng {
            seed: Zeroizing::new(seed),
            counter: 0,
            block: Zeroizing::new([0u8; 32]),
            used: 32,
        };
        let mut signing_key = Zeroizing::new(vec![0u8; FALCON_SIGNING_KEY_LEN]);
        let mut public_key = vec![0u8; FALCON_PUBLIC_KEY_LEN];
        KeyPairGeneratorStandard::default().keygen(
            FALCON_LOGN,
            &mut rng,
            &mut signing_key,
            &mut public_key,
        );
        let address = falcon_address(&public_key);
        Self {
            seed: Zeroizing::new(seed),
            signing_key,
            public_key,
            address,
        }
    }

    pub fn seed(&self) -> &[u8; 32] {
        &self.seed
    }

    pub fn address(&self) -> &[u8; 32] {
        &self.address
    }

    /// The 897-byte public key that hashes to the address.
    pub fn public_key(&self) -> &[u8] {
        &self.public_key
    }

    /// The encoded signing key, for tools that build transactions.
    pub fn signing_key_bytes(&self) -> &[u8] {
        &self.signing_key
    }

    /// Signs `message` under the domain separation string `domain`. The
    /// signature is randomized: signing twice gives different bytes.
    pub fn sign(&self, domain: &[u8], message: &[u8]) -> Vec<u8> {
        let mut signing_key = SigningKeyStandard::decode(&self.signing_key)
            .expect("the signing key was produced by keygen");
        let mut signature = vec![0u8; FALCON_SIGNATURE_LEN];
        signing_key.sign(
            &mut rand_core::OsRng,
            &DomainContext(domain),
            &HASH_ID_RAW,
            message,
            &mut signature,
        );
        signature
    }
}
