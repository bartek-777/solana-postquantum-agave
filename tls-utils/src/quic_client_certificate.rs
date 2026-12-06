use {
    crate::{ChannelIdentity, new_dummy_x509_certificate},
    rustls::pki_types::{CertificateDer, PrivateKeyDer},
    solana_keypair::Keypair,
    std::sync::Arc,
};

pub struct QuicClientCertificate {
    pub certificate: CertificateDer<'static>,
    pub key: PrivateKeyDer<'static>,
    /// PoC: the post-quantum channel key that goes with the identity in the
    /// certificate. `None` for a throw-away identity, which has nothing to
    /// prove.
    pub channel_identity: Option<Arc<ChannelIdentity>>,
}

impl QuicClientCertificate {
    pub fn new(keypair: Option<&Keypair>) -> Self {
        let channel_identity = keypair.map(|keypair| Arc::new(ChannelIdentity::derive(keypair)));
        let keypair = if let Some(keypair) = keypair {
            keypair
        } else {
            &Keypair::new()
        };
        let (certificate, key) = new_dummy_x509_certificate(keypair);
        Self {
            certificate,
            key,
            channel_identity,
        }
    }
}
