//! Post-quantum proof of a QUIC client's identity.
//!
//! PoC. A node's certificate only says who the client claims to be; this
//! proof shows it, with the Falcon-512 key whose hash the identity is (see
//! `agave_pq_auth::channel`). The client signs a value that only this TLS
//! session has and sends its public key and the signature as the first
//! unidirectional stream of the connection. The transaction-ingest server
//! uses it to decide whether a client that claims a staked identity gets
//! that identity's share of capacity.

use {
    agave_pq_auth::channel,
    solana_keypair::Keypair,
    solana_pubkey::Pubkey,
    solana_signer::Signer,
    std::{
        collections::HashMap,
        net::SocketAddr,
        sync::{Arc, LazyLock, Mutex},
    },
};

/// A node's identity key, for proving the identity on a connection.
pub struct ChannelIdentity {
    keypair: Keypair,
}

impl ChannelIdentity {
    /// The identity `keypair`. Only a Falcon-512 key pair can prove
    /// anything; with any other kind no proof is sent, and servers treat
    /// the connection as one from nobody in particular.
    pub fn derive(keypair: &Keypair) -> Self {
        Self {
            keypair: keypair.insecure_clone(),
        }
    }

    pub fn node(&self) -> Pubkey {
        self.keypair.pubkey()
    }

    /// The proof for the session with exporter value `binding`.
    pub fn prove(&self, binding: &[u8; channel::BINDING_LEN]) -> Option<Vec<u8>> {
        let falcon = self.keypair.falcon()?;
        let node = self.keypair.pubkey();
        let signature = falcon.sign(channel::DOMAIN, &channel::proof_message(binding, &node));
        Some(channel::encode_proof(falcon.public_key(), &signature))
    }

    /// Sends the proof for `connection`. Call right after the handshake,
    /// before opening any other stream. Returns whether it was sent.
    pub async fn send_proof(&self, connection: &quinn::Connection) -> bool {
        let mut binding = [0u8; channel::BINDING_LEN];
        if connection
            .export_keying_material(&mut binding, channel::EXPORTER_LABEL, b"")
            .is_err()
        {
            return false;
        }
        let Some(proof) = self.prove(&binding) else {
            return false;
        };
        let Ok(mut stream) = connection.open_uni().await else {
            return false;
        };
        stream.write_all(&proof).await.is_ok() && stream.finish().is_ok()
    }
}

/// Checks the proof the node claiming identity `client` sent on
/// `connection`: its key hashes to `client` and signed this session.
pub fn verify_channel_proof(connection: &quinn::Connection, client: &Pubkey, proof: &[u8]) -> bool {
    let mut binding = [0u8; channel::BINDING_LEN];
    connection
        .export_keying_material(&mut binding, channel::EXPORTER_LABEL, b"")
        .is_ok()
        && channel::verify_proof(&binding, client, proof)
}

/// True if `bytes` has the shape of a channel proof, as opposed to a
/// transaction: a server that did not ask for one can drop it unread.
pub fn looks_like_channel_proof(bytes: &[u8]) -> bool {
    channel::is_proof_shaped(bytes)
}

/// True if `bytes`, the first bytes of a stream, start like a channel
/// proof.
pub fn starts_like_channel_proof(bytes: &[u8]) -> bool {
    channel::starts_like_proof(bytes)
}

/// Length of a channel proof.
pub const CHANNEL_PROOF_LEN: usize = channel::PROOF_LEN;

static ENDPOINT_IDENTITIES: LazyLock<Mutex<HashMap<SocketAddr, Arc<ChannelIdentity>>>> =
    LazyLock::new(Default::default);

/// Records the identity that the client endpoint bound to `local_addr`
/// connects with, or forgets it. PoC shortcut: connection workers hold an
/// endpoint, not the identity it was configured with, and look the identity
/// up here by the endpoint's address instead of having it passed down.
pub fn set_endpoint_channel_identity(
    local_addr: SocketAddr,
    identity: Option<Arc<ChannelIdentity>>,
) {
    let mut identities = ENDPOINT_IDENTITIES.lock().unwrap();
    match identity {
        Some(identity) => identities.insert(local_addr, identity),
        None => identities.remove(&local_addr),
    };
}

/// The identity recorded for the client endpoint bound to `local_addr`.
pub fn endpoint_channel_identity(local_addr: &SocketAddr) -> Option<Arc<ChannelIdentity>> {
    ENDPOINT_IDENTITIES.lock().unwrap().get(local_addr).cloned()
}
