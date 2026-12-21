use std::sync::Arc;

use anyhow::Context;
use rustls::{ClientConfig, RootCertStore};

pub fn install_crypto_provider() {
    // Fails only if a provider is already installed, which is fine.
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
}

/// TLS with the public web PKI roots (compiled in, so the container needs no CA bundle).
pub fn client_config(alpn: &[&[u8]]) -> anyhow::Result<ClientConfig> {
    let roots = RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };
    let mut config = ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .context("configuring TLS")?
    .with_root_certificates(roots)
    .with_no_client_auth();
    config.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    Ok(config)
}

#[cfg(test)]
mod tests {
    #[test]
    fn builds_config() {
        super::install_crypto_provider();
        super::client_config(&[b"h2"]).unwrap();
    }
}
