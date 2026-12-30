//! sessvault license integration via `arcvanti-license-sdk`.
//!
//! Phase 5 rollout: sessvault verifies signed Ed25519 license tokens offline from
//! the SDK cache (or refreshes online using the license server) with the
//! embedded public verification key. Feature gating is opt-in: without
//! `DEVTOOLS_ENFORCE=1`, all functionality remains available (open-source
//! rights are permanent).

use arcvanti_license_sdk::{
    Entitlement, License, LicenseClient, LicenseClientConfig, LicenseError, LicenseResult,
};

/// Public verification key embedded at build time (public key only — the
/// private signing key never leaves the server).
const EMBEDDED_PUBLIC_KEY_PEM: &str = include_str!("../pki/license_public_key.pem");

/// Feature ids sessvault's commercial entitlements may gate.
pub const FEATURES: &[&str] = &["latency_profiling", "token_audit", "payload_redaction"];

/// Current unix time in seconds.
pub fn current_time() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::SystemTime::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Build the SDK client configuration from the license key and server.
pub fn sdk_config(server: &str, key: &str) -> LicenseClientConfig {
    let cache_dir = std::env::var("ARC_LICENSE_CACHE_DIR").unwrap_or_else(|_| {
        let base = std::env::var("XDG_CACHE_HOME").unwrap_or_else(|_| {
            format!(
                "{}/.cache",
                std::env::var("HOME").unwrap_or_else(|_| "/tmp".to_string())
            )
        });
        format!("{base}/arcvanti/sessvault")
    });

    LicenseClientConfig {
        product: "sessvault".to_string(),
        public_key_path: String::new(),
        public_key_pem: Some(EMBEDDED_PUBLIC_KEY_PEM.to_string()),
        cache_dir,
        license_key: Some(key.to_string()),
        license_server: Some(server.trim_end_matches('/').to_string()),
        now_fn: current_time,
    }
}

/// Create a client for the given key/server (for callers that need the client
/// directly, e.g. feature-gated commands).
pub fn client_for(key: &str, server: &str) -> LicenseResult<LicenseClient> {
    LicenseClient::new(sdk_config(server, key))
}

/// Load and verify a license token: offline cache first, then online refresh.
pub async fn load_license(key: &str, server: &str) -> LicenseResult<License> {
    let client = client_for(key, server)?;
    client.load().await
}

/// Check a license when enforcement is enabled.
///
/// Returns Ok(()) when a valid token for this product is available (from the
/// offline cache or refreshed online). `NotConfigured` means no token could be
/// obtained; callers decide whether to fall back to another validation path.
pub async fn check_license(key: &str, server: &str) -> LicenseResult<()> {
    let _license = load_license(key, server).await?;
    Ok(())
}

/// Check whether a feature is entitled on the loaded license.
///
/// When no license is available (`NotConfigured`), returns Ok(()) because
/// open-source functionality remains available (enforcement is opt-in).
pub async fn require_feature(feature: &str) -> LicenseResult<()> {
    let Some(key) = std::env::var("DEVTOOLS_LICENSE_KEY").ok() else {
        return Ok(());
    };
    let server = std::env::var("LICENSE_SERVER")
        .unwrap_or_else(|_| "https://arcvanti-devtools.fly.dev".to_string());
    match load_license(&key, &server).await {
        Ok(license) => license.require_feature(feature),
        Err(LicenseError::NotConfigured) => Ok(()),
        Err(e) => Err(e),
    }
}

/// Get an entitlement for a feature, if available.
///
/// When no license is available, returns a non-entitled entitlement because
/// enforcement is opt-in.
pub async fn get_entitlement(feature: &str) -> LicenseResult<Entitlement> {
    let Some(key) = std::env::var("DEVTOOLS_LICENSE_KEY").ok() else {
        return Ok(Entitlement {
            enabled: false,
            limit: None,
        });
    };
    let server = std::env::var("LICENSE_SERVER")
        .unwrap_or_else(|_| "https://arcvanti-devtools.fly.dev".to_string());
    match load_license(&key, &server).await {
        Ok(license) => license.get_entitlement(feature),
        Err(LicenseError::NotConfigured) => Ok(Entitlement {
            enabled: false,
            limit: None,
        }),
        Err(e) => Err(e),
    }
}
