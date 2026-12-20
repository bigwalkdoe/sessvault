//! Optional license enforcement for paid builds.
//!
//! Enforcement is opt-in: set `DEVTOOLS_ENFORCE=1` to require a valid key from
//! `DEVTOOLS_LICENSE_KEY` against `LICENSE_SERVER` before the CLI runs. Open
//! source and source builds are unaffected.

use anyhow::{Context, Result, bail};
use serde::Deserialize;

#[derive(Deserialize)]
struct LicenseResponse {
    valid: bool,
}

/// Check the license when enforcement is enabled. Returns Ok(()) if the build
/// is not enforcing licenses, or when the key validates.
pub async fn check() -> Result<()> {
    if std::env::var("DEVTOOLS_ENFORCE").ok().as_deref() != Some("1") {
        return Ok(());
    }

    let key = std::env::var("DEVTOOLS_LICENSE_KEY")
        .context("DEVTOOLS_ENFORCE=1 but DEVTOOLS_LICENSE_KEY is not set")?;
    let server = std::env::var("LICENSE_SERVER")
        .unwrap_or_else(|_| "https://licenses.example.com".to_string());
    let url = format!(
        "{}/license/validate?key={}&product=sessvault",
        server.trim_end_matches('/'),
        key
    );

    let resp = reqwest::get(&url)
        .await
        .context("license server unreachable")?
        .json::<LicenseResponse>()
        .await
        .context("invalid license server response")?;

    if !resp.valid {
        bail!("invalid or expired license key (set DEVTOOLS_LICENSE_KEY or purchase a license)");
    }
    Ok(())
}
