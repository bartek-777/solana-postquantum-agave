//! ML-KEM-768 key exchange for TLS 1.3.
//!
//! PoC (Alpenglow white paper v1.2, section 5.7, "Authenticated Channels"):
//! "satisfactory post-quantum key exchange standards already exist, e.g.
//! based on the standardized ML-KEM-768 (the ciphertext even fits into a
//! single MTU-sized packet)".
//!
//! This is the pure ML-KEM-768 TLS group (`MLKEM768`, code point 0x0201,
//! draft-ietf-tls-mlkem): the client's key share is a fresh encapsulation
//! key (1,184 bytes), the server's is the ciphertext (1,088 bytes), and the
//! 32-byte shared secret feeds the TLS key schedule. The lattice arithmetic
//! is the RustCrypto `ml-kem` crate (FIPS 203); this file only adapts it to
//! rustls. It is not a hybrid with X25519: the paper names ML-KEM alone.

use {
    ml_kem::{
        DecapsulationKey768, EncapsulationKey768,
        kem::{Decapsulate, KeyExport, TryKeyInit},
    },
    rustls::{
        Error, NamedGroup, PeerMisbehaved, ProtocolVersion,
        crypto::{ActiveKeyExchange, CompletedKeyExchange, SharedSecret, SupportedKxGroup},
        ffdhe_groups::FfdheGroup,
    },
};

/// Length of the client's key share: an ML-KEM-768 encapsulation key.
pub const MLKEM768_ENCAPSULATION_KEY_LEN: usize = 1184;
/// Length of the server's key share: an ML-KEM-768 ciphertext.
pub const MLKEM768_CIPHERTEXT_LEN: usize = 1088;

/// The ML-KEM-768 key exchange group for rustls.
pub static MLKEM768: &dyn SupportedKxGroup = &MlKem768;

#[derive(Debug)]
struct MlKem768;

fn random<const N: usize>() -> Result<[u8; N], Error> {
    let mut bytes = [0u8; N];
    rustls::crypto::ring::default_provider()
        .secure_random
        .fill(&mut bytes)
        .map_err(|_| Error::FailedToGetRandomBytes)?;
    Ok(bytes)
}

impl SupportedKxGroup for MlKem768 {
    /// Client side: a fresh key pair; the encapsulation key is sent.
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let decapsulation_key = DecapsulationKey768::from_seed(random::<64>()?.into());
        let encapsulation_key = decapsulation_key.encapsulation_key().to_bytes().to_vec();
        Ok(Box::new(ClientKeyShare {
            decapsulation_key,
            encapsulation_key,
        }))
    }

    /// Server side: encapsulate to the client's key; the ciphertext is sent.
    fn start_and_complete(&self, client_key: &[u8]) -> Result<CompletedKeyExchange, Error> {
        // Decoding checks the length and that the key is well formed.
        let encapsulation_key = EncapsulationKey768::new_from_slice(client_key)
            .map_err(|_| Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare))?;
        // ML-KEM.Encaps is exactly this: the internal function on 32 fresh
        // uniformly random bytes (FIPS 203, algorithm 20). The crate's
        // randomized entry point wants a `rand_core` 0.10 generator, which
        // nothing else in this workspace provides.
        let (ciphertext, shared_secret) =
            encapsulation_key.encapsulate_deterministic(&random::<32>()?.into());
        Ok(CompletedKeyExchange {
            group: NamedGroup::MLKEM768,
            pub_key: ciphertext.to_vec(),
            secret: SharedSecret::from(shared_secret.as_slice()),
        })
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::MLKEM768
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        version == ProtocolVersion::TLSv1_3
    }
}

struct ClientKeyShare {
    decapsulation_key: DecapsulationKey768,
    encapsulation_key: Vec<u8>,
}

impl ActiveKeyExchange for ClientKeyShare {
    fn complete(self: Box<Self>, ciphertext: &[u8]) -> Result<SharedSecret, Error> {
        // A wrong length is the only way this fails; a ciphertext that was
        // not made for this key decapsulates to an unrelated secret and the
        // handshake then fails at the Finished messages.
        let shared_secret = self
            .decapsulation_key
            .decapsulate_slice(ciphertext)
            .map_err(|_| Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare))?;
        Ok(SharedSecret::from(shared_secret.as_slice()))
    }

    fn pub_key(&self) -> &[u8] {
        &self.encapsulation_key
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::MLKEM768
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn both_sides_derive_the_same_secret() {
        let client = MLKEM768.start().unwrap();
        assert_eq!(client.pub_key().len(), MLKEM768_ENCAPSULATION_KEY_LEN);
        assert_eq!(client.group(), NamedGroup::MLKEM768);
        let server = MLKEM768.start_and_complete(client.pub_key()).unwrap();
        assert_eq!(server.pub_key.len(), MLKEM768_CIPHERTEXT_LEN);
        assert_eq!(server.group, NamedGroup::MLKEM768);
        let client_secret = client.complete(&server.pub_key).unwrap();
        assert_eq!(client_secret.secret_bytes().len(), 32);
        assert_eq!(client_secret.secret_bytes(), server.secret.secret_bytes());
    }

    #[test]
    fn every_exchange_is_fresh() {
        let client = MLKEM768.start().unwrap();
        let first = MLKEM768.start_and_complete(client.pub_key()).unwrap();
        let second = MLKEM768.start_and_complete(client.pub_key()).unwrap();
        assert_ne!(first.pub_key, second.pub_key);
        assert_ne!(first.secret.secret_bytes(), second.secret.secret_bytes());
        assert_ne!(client.pub_key(), MLKEM768.start().unwrap().pub_key());
    }

    #[test]
    fn malformed_key_shares_are_refused() {
        let client = MLKEM768.start().unwrap();
        // An X25519-sized share, a truncated key, and a key with a
        // coefficient out of range (all-ones bytes) are not encapsulation keys.
        assert!(MLKEM768.start_and_complete(&[7u8; 32]).is_err());
        let key = client.pub_key().to_vec();
        assert!(MLKEM768.start_and_complete(&key[..key.len() - 1]).is_err());
        let mut out_of_range = key.clone();
        out_of_range[..32].fill(0xff);
        assert!(MLKEM768.start_and_complete(&out_of_range).is_err());
        // A ciphertext of the wrong length is refused; one that is merely
        // wrong yields a different secret (implicit rejection).
        let server = MLKEM768.start_and_complete(&key).unwrap();
        let mut tampered = server.pub_key.clone();
        tampered[0] ^= 1;
        let other = MLKEM768.start().unwrap();
        assert!(other.complete(&server.pub_key[..100]).is_err());
        let secret = client.complete(&tampered).unwrap();
        assert_ne!(secret.secret_bytes(), server.secret.secret_bytes());
    }
}
