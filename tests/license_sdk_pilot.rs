#![cfg(feature = "arcvanti-license-sdk")]
//! Phase 5 rollout pilot acceptance tests for the sessvault license integration.

use arcvanti_license_sdk::{LicenseClient, LicenseClientConfig};
use std::time::{SystemTime, UNIX_EPOCH};

fn now_i64() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

/// Test public key — vendored copy of the Arcvanti public verification key
/// (public key only; the private signing key never leaves the server).
fn public_key_path() -> String {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("pki/license_public_key.pem")
        .to_str()
        .unwrap()
        .to_string()
}

fn make_config(cache_dir: &std::path::Path) -> LicenseClientConfig {
    LicenseClientConfig {
        product: "sessvault".to_string(),
        public_key_path: public_key_path(),
        public_key_pem: None,
        cache_dir: cache_dir.to_string_lossy().into_owned(),
        license_key: None,
        license_server: None,
        now_fn: || now_i64(),
    }
}

#[test]
fn config_uses_sessvault_product_id() {
    let cfg = make_config(std::path::Path::new("/tmp"));
    assert_eq!(cfg.product, "sessvault");
}

#[test]
fn public_key_file_exists() {
    let path = public_key_path();
    assert!(
        std::path::Path::new(&path).exists(),
        "public key at {path} missing"
    );
}

#[tokio::test]
async fn client_creation_with_public_key() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = make_config(dir.path());
    let client = LicenseClient::new(cfg).expect("client should be created with valid public key");
    // Without a cached license, load() returns NotConfigured (opt-in: no gate).
    let result = client.load().await;
    assert!(matches!(
        result,
        Err(arcvanti_license_sdk::LicenseError::NotConfigured)
    ));
}

#[tokio::test]
async fn feature_check_without_license_returns_ok() {
    // Open-source functionality remains available when no license exists.
    let dir = tempfile::tempdir().unwrap();
    let cfg = make_config(dir.path());
    let client = LicenseClient::new(cfg).unwrap();
    let r = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        client.require_feature_async("vault_watch"),
    )
    .await;
    assert!(r.is_ok());
}

#[test]
fn sdk_config_embeds_public_key() {
    let cfg = sessvault::license_sdk::sdk_config("https://licenses.example.com", "test-key");
    assert_eq!(cfg.product, "sessvault");
    assert_eq!(cfg.license_key.as_deref(), Some("test-key"));
    assert_eq!(
        cfg.license_server.as_deref(),
        Some("https://licenses.example.com")
    );
    let pem = cfg.public_key_pem.expect("embedded public key");
    assert!(pem.contains("BEGIN PUBLIC KEY"));
    assert!(pem.contains("END PUBLIC KEY"));
    // The vendored key matches the embedded PEM.
    let vendored = std::fs::read_to_string(public_key_path()).unwrap();
    assert_eq!(pem, vendored);
}
