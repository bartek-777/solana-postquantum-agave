use {
    rustls::{
        ClientConfig, ConfigBuilder, ServerConfig, client::WantsClientCert, server::WantsServerCert,
    },
    std::sync::Arc,
};

pub fn tls_client_config_builder() -> ConfigBuilder<ClientConfig, WantsClientCert> {
    tls_client_config_builder_with_provider(crate::crypto_provider())
}

/// Like [`tls_client_config_builder`] with another set of algorithms; lets
/// tests play a peer that does not meet this node's requirements.
pub fn tls_client_config_builder_with_provider(
    provider: rustls::crypto::CryptoProvider,
) -> ConfigBuilder<ClientConfig, WantsClientCert> {
    ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(crate::SkipServerVerification::new())
}

pub fn tls_server_config_builder() -> ConfigBuilder<ServerConfig, WantsServerCert> {
    ServerConfig::builder_with_provider(Arc::new(crate::crypto_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_client_cert_verifier(crate::SkipClientVerification::new())
}
