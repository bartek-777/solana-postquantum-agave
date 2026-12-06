pub use rustls::crypto::CryptoProvider;
use {
    quinn::crypto::rustls::{NoInitialCipherSuite, QuicClientConfig, QuicServerConfig},
    rustls::{CipherSuite, NamedGroup, SupportedCipherSuite},
    std::sync::Arc,
};

/// The cryptography every QUIC channel of this node uses.
///
/// PoC (Alpenglow white paper v1.2, section 5.7, "Authenticated Channels"):
///
/// * Key exchange is ML-KEM-768 and nothing else (see [`crate::mlkem`]);
///   upstream Agave uses X25519, which a quantum computer breaks.
/// * "AES-128 falls below our desired security level, so AES-192 should be
///   used at minimum." TLS 1.3 has no AES-192 suite, so the only suite
///   offered and accepted is AES-256-GCM. ChaCha20-Poly1305 also has a
///   256-bit key but is left out to keep to what the paper names.
///
/// Still classical: the Ed25519 certificates that identify peers. Recorded
/// traffic stays confidential against a later quantum computer, but one
/// that exists during the handshake could impersonate a peer.
pub fn crypto_provider() -> CryptoProvider {
    let mut provider = rustls::crypto::ring::default_provider();
    provider.kx_groups = vec![crate::mlkem::MLKEM768];
    provider
        .cipher_suites
        .retain(|suite| suite.suite() == CHANNEL_CIPHER_SUITE);
    provider
}

/// The one cipher suite [`crypto_provider`] allows.
pub const CHANNEL_CIPHER_SUITE: CipherSuite = CipherSuite::TLS13_AES_256_GCM_SHA384;

/// The suite QUIC uses for its Initial packets. Those are protected with
/// AES-128-GCM under keys derived from values on the wire (RFC 9001, section
/// 5.2), which gives no secrecy by design and carries no application data,
/// so it does not weaken the channel. quinn normally takes this suite from
/// the provider's list; with AES-128 removed from the list it has to be
/// handed over separately.
fn quic_initial_suite() -> rustls::quic::Suite {
    rustls::crypto::ring::default_provider()
        .cipher_suites
        .iter()
        .find_map(|suite| match suite {
            SupportedCipherSuite::Tls13(tls13)
                if tls13.common.suite == CipherSuite::TLS13_AES_128_GCM_SHA256 =>
            {
                tls13.quic_suite()
            }
            _ => None,
        })
        .expect("ring provides the QUIC initial cipher suite")
}

/// Wraps a TLS client config built with [`crate::tls_client_config_builder`]
/// for use with quinn.
pub fn quic_client_config(
    tls: rustls::ClientConfig,
) -> Result<QuicClientConfig, NoInitialCipherSuite> {
    QuicClientConfig::with_initial(Arc::new(tls), quic_initial_suite())
}

/// Wraps a TLS server config built with [`crate::tls_server_config_builder`]
/// for use with quinn.
pub fn quic_server_config(
    tls: rustls::ServerConfig,
) -> Result<QuicServerConfig, NoInitialCipherSuite> {
    QuicServerConfig::with_initial(Arc::new(tls), quic_initial_suite())
}

/// What a peer that does ML-KEM-768 but only speaks AES-128-GCM or
/// ChaCha20-Poly1305 would offer. For tests that check such a peer is
/// refused.
pub fn crypto_provider_without_aes256_for_tests() -> CryptoProvider {
    let mut provider = rustls::crypto::ring::default_provider();
    provider.kx_groups = vec![crate::mlkem::MLKEM768];
    provider
        .cipher_suites
        .retain(|suite| suite.suite() != CHANNEL_CIPHER_SUITE);
    provider
}

/// What an upstream Agave peer offers: X25519 key exchange (with AES-256
/// among its cipher suites). For tests that check such a peer is refused.
pub fn crypto_provider_classical_key_exchange_for_tests() -> CryptoProvider {
    let mut provider = rustls::crypto::ring::default_provider();
    provider
        .kx_groups
        .retain(|kx| kx.name() == NamedGroup::X25519);
    provider
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_ml_kem_768_is_offered() {
        let groups: Vec<_> = crypto_provider()
            .kx_groups
            .iter()
            .map(|group| group.name())
            .collect();
        assert_eq!(groups, [NamedGroup::MLKEM768]);
    }

    #[test]
    fn only_aes_256_is_offered() {
        let suites: Vec<_> = crypto_provider()
            .cipher_suites
            .iter()
            .map(|suite| suite.suite())
            .collect();
        assert_eq!(suites, [CipherSuite::TLS13_AES_256_GCM_SHA384]);
        assert!(
            crypto_provider_without_aes256_for_tests()
                .cipher_suites
                .iter()
                .all(|suite| suite.suite() != CipherSuite::TLS13_AES_256_GCM_SHA384)
        );
        // Both QUIC wrappers accept a config that has no AES-128 suite.
        let client = crate::tls_client_config_builder().with_no_client_auth();
        assert!(quic_client_config(client).is_ok());
    }
}
