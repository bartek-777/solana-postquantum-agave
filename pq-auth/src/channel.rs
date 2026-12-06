//! Post-quantum authentication of channels between nodes.
//!
//! PoC. The Alpenglow white paper (v1.2, section 5.7) asks for channels
//! with post-quantum key exchange and says only that keys are "derived with
//! a key exchange protocol using the public keys"; it does not say how a
//! node proves who it is. Upstream Agave uses Ed25519 certificates for
//! that, which a quantum computer can forge. In this fork a node's identity
//! is the hash of a Falcon-512 public key, and the node proves the identity
//! on top of the TLS session:
//!
//! * after the TLS handshake the connecting node signs, with its identity
//!   key, a value that TLS derives from that one session (an exporter,
//!   RFC 8446 section 7.5) together with its own identity;
//! * it sends its public key and the signature;
//! * the accepting node checks that the key hashes to the identity the
//!   node claims and that the signature is valid.
//!
//! Someone in the middle of the connection ends up in two different TLS
//! sessions with two different exporter values, so a proof made for one
//! does not verify in the other. The certificate of the TLS handshake
//! carries no trust at all; it only names the identity being claimed.
//!
//! (Until node identities became Falcon key hashes the proof was made with
//! a separate "channel key" registered on chain. That registry is gone:
//! the identity is its own proof of which key is the right one.)

use {
    crate::{FALCON_512_PUBLIC_KEY_LEN, FALCON_512_SIGNATURE_LEN, SCHEME_FALCON_512},
    solana_pubkey::Pubkey,
};

/// Domain separation string of channel proofs.
pub const DOMAIN: &[u8] = b"agave-channel-auth-v2";

/// Label for the TLS exporter both sides compute for a session.
pub const EXPORTER_LABEL: &[u8] = b"EXPORTER-agave-channel-auth-v1";
/// Length of the exporter value.
pub const BINDING_LEN: usize = 32;

const PROOF_MAGIC: [u8; 8] = *b"AXCHAUT2";
/// Length of the proof a connecting node sends: a tag, its public key and
/// its signature.
pub const PROOF_LEN: usize =
    PROOF_MAGIC.len() + FALCON_512_PUBLIC_KEY_LEN + FALCON_512_SIGNATURE_LEN;
/// Length of a node's public key.
pub const PUBLIC_KEY_LEN: usize = FALCON_512_PUBLIC_KEY_LEN;

/// What a node signs for the session with exporter value `binding`.
pub fn proof_message(binding: &[u8; BINDING_LEN], client: &Pubkey) -> [u8; BINDING_LEN + 32] {
    let mut message = [0u8; BINDING_LEN + 32];
    message[..BINDING_LEN].copy_from_slice(binding);
    message[BINDING_LEN..].copy_from_slice(client.as_ref());
    message
}

/// Puts a proof together from the node's public key and its signature over
/// [`proof_message`] under [`DOMAIN`].
pub fn encode_proof(public_key: &[u8], signature: &[u8]) -> Vec<u8> {
    let mut proof = Vec::with_capacity(PROOF_LEN);
    proof.extend_from_slice(&PROOF_MAGIC);
    proof.extend_from_slice(public_key);
    proof.extend_from_slice(signature);
    proof
}

/// Checks the proof that the node claiming identity `client` sent for the
/// session with exporter value `binding`: the key in the proof hashes to
/// `client`, and it signed this session.
pub fn verify_proof(binding: &[u8; BINDING_LEN], client: &Pubkey, proof: &[u8]) -> bool {
    if proof.len() != PROOF_LEN {
        return false;
    }
    let Some(rest) = proof.strip_prefix(&PROOF_MAGIC) else {
        return false;
    };
    let (public_key, signature) = rest.split_at(FALCON_512_PUBLIC_KEY_LEN);
    crate::derive_address(SCHEME_FALCON_512, public_key) == *client
        && crate::verify_falcon(public_key, DOMAIN, &proof_message(binding, client), signature)
}

/// True if `bytes`, the beginning of a longer message, start like a proof.
pub fn starts_like_proof(bytes: &[u8]) -> bool {
    bytes.starts_with(&PROOF_MAGIC)
}

/// True if `bytes` has the shape of a proof: the right prefix and length.
pub fn is_proof_shaped(bytes: &[u8]) -> bool {
    bytes.len() == PROOF_LEN && bytes.starts_with(&PROOF_MAGIC)
}

#[cfg(all(test, feature = "sign"))]
mod tests {
    use {
        super::*,
        crate::signer::FalconKeypair,
        fn_dsa_comm::{DomainContext, HASH_ID_RAW},
        fn_dsa_sign::{SigningKey, SigningKeyStandard},
    };

    fn prove(key: &FalconKeypair, binding: &[u8; BINDING_LEN], client: &Pubkey) -> Vec<u8> {
        let mut signing_key = SigningKeyStandard::decode(&key.signing_key).unwrap();
        let mut signature = vec![0u8; FALCON_512_SIGNATURE_LEN];
        signing_key.sign(
            &mut rand_core::OsRng,
            &DomainContext(DOMAIN),
            &HASH_ID_RAW,
            &proof_message(binding, client),
            &mut signature,
        );
        encode_proof(&key.public_key, &signature)
    }

    #[test]
    fn a_proof_is_bound_to_identity_and_session() {
        let key = FalconKeypair::generate(&mut rand_core::OsRng);
        let node = key.address();
        let binding = [7u8; BINDING_LEN];
        let proof = prove(&key, &binding, &node);
        assert_eq!(proof.len(), PROOF_LEN);
        assert!(is_proof_shaped(&proof));
        assert!(verify_proof(&binding, &node, &proof));

        // Another session (what someone relaying the handshake would be in).
        assert!(!verify_proof(&[8u8; BINDING_LEN], &node, &proof));
        // A node cannot prove an identity that is not the hash of its key:
        // neither by reusing its proof under another name ...
        let other = FalconKeypair::generate(&mut rand_core::OsRng);
        assert!(!verify_proof(&binding, &other.address(), &proof));
        // ... nor by signing the other identity with its own key.
        let forged = prove(&key, &binding, &other.address());
        assert!(!verify_proof(&binding, &other.address(), &forged));
        // Damaged or truncated proofs.
        for position in [3, 100, PROOF_LEN - 5] {
            let mut damaged = proof.clone();
            damaged[position] ^= 1;
            assert!(!verify_proof(&binding, &node, &damaged));
        }
        assert!(!verify_proof(&binding, &node, &proof[..PROOF_LEN - 1]));
        assert!(!is_proof_shaped(&proof[8..]));
    }
}
