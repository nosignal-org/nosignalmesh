uniffi::setup_scaffolding!();

#[cfg(feature = "server")]
pub mod auth;
pub mod blob_store;
pub mod bootstrap_client;
pub mod lan_drop;
#[cfg(feature = "server")]
pub mod leaderboard;
#[cfg(feature = "server")]
pub mod mdns_broadcaster;
#[cfg(feature = "server")]
pub mod metrics_db;
pub mod mobile_http;
pub mod policy;
pub mod private_sync;
pub mod qr_svg;
pub mod remote_range;
pub mod router;
pub mod seed_gate;
#[cfg(feature = "server")]
pub mod sidecar;
#[cfg(feature = "server")]
pub mod storage_mgr;
pub mod swarm;
pub mod ticket;
pub mod uniffi_api;
#[cfg(feature = "server")]
pub mod updater;
#[cfg(feature = "server")]
pub mod webui;
pub mod zim_reader;
pub mod zim_scan;

/// Builds a `rustls::ClientConfig` backed by `ring` and compiled-in Mozilla `webpki-roots`
/// so static Linux musl binaries and Android mobile builds never fail on missing host CA stores
/// or uninitialized `rustls-platform-verifier`.
#[allow(deprecated)]
pub fn build_webpki_tls_config() -> rustls::ClientConfig {
    let provider = std::sync::Arc::new(rustls::crypto::ring::default_provider());
    let _ = rustls::crypto::ring::default_provider().install_default();
    let roots = rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let mut cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("rustls safe default protocol versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    cfg
}

/// Returns a `reqwest::ClientBuilder` preconfigured with `ring` + `webpki-roots` TLS.
pub fn webpki_reqwest_client_builder() -> reqwest::ClientBuilder {
    reqwest::Client::builder().tls_backend_preconfigured(build_webpki_tls_config())
}

#[cfg(test)]
mod tls_tests {
    use super::*;

    #[test]
    fn webpki_tls_reqwest_client_builds_without_platform_verifier() {
        let cfg = build_webpki_tls_config();
        assert_eq!(cfg.alpn_protocols, vec![b"http/1.1".to_vec()]);
        let client = webpki_reqwest_client_builder().build();
        assert!(client.is_ok(), "webpki reqwest client build failed: {:?}", client.err());
    }
}
