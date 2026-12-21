//! Optional license enforcement for paid builds.
//!
//! Enforcement is opt-in: set `DEVTOOLS_ENFORCE=1` to require a valid key from
//! `DEVTOOLS_LICENSE_KEY` against `LICENSE_SERVER` before the CLI runs. Open
//! source and source builds are unaffected.

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::time::Duration;

#[derive(Serialize)]
struct LicenseRequest<'a> {
    key: &'a str,
    product: &'a str,
}

#[derive(Deserialize)]
struct LicenseResponse {
    valid: bool,
}

fn validate_server(server: &str) -> Result<reqwest::Url> {
    let url = reqwest::Url::parse(server).context("invalid LICENSE_SERVER URL")?;
    let host = url.host_str().unwrap_or_default();
    let is_local = host == "localhost" || host == "127.0.0.1" || host == "::1";
    if url.scheme() != "https" && !is_local {
        bail!(
            "LICENSE_SERVER must use https (got scheme '{}')",
            url.scheme()
        );
    }
    Ok(url)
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
        .unwrap_or_else(|_| "https://arcvanti-devtools.fly.dev".to_string());
    let base = validate_server(server.trim_end_matches('/'))?;
    let url = base
        .join("license/validate")
        .context("invalid license validation URL")?;

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .connect_timeout(Duration::from_secs(5))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .context("failed to build HTTP client")?;

    let resp = client
        .post(url)
        .json(&LicenseRequest {
            key: &key,
            product: "sessvault",
        })
        .send()
        .await
        .context("license server unreachable")?;

    let status = resp.status();
    if !status.is_success() {
        bail!("license validation failed with HTTP status {}", status);
    }

    let body: LicenseResponse = resp
        .json()
        .await
        .context("invalid license server response")?;

    if !body.valid {
        bail!("invalid or expired license key (set DEVTOOLS_LICENSE_KEY or purchase a license)");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::thread;

    #[test]
    fn validate_server_rejects_non_https() {
        let err = validate_server("http://example.com")
            .unwrap_err()
            .to_string();
        assert!(err.contains("https"));
    }

    #[test]
    fn validate_server_accepts_https() {
        let url = validate_server("https://arcvanti-devtools.fly.dev").unwrap();
        assert_eq!(url.scheme(), "https");
    }

    #[test]
    fn validate_server_allows_localhost_http() {
        let url = validate_server("http://localhost:8080").unwrap();
        assert_eq!(url.host_str(), Some("localhost"));
    }

    #[test]
    fn check_posts_key_in_body_not_url() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = [0u8; 4096];
            let n = stream.read(&mut buf).unwrap();
            let req = String::from_utf8_lossy(&buf[..n]).to_string();
            let body = r#"{"valid":true}"#;
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            stream.write_all(response.as_bytes()).unwrap();
            req
        });

        unsafe {
            std::env::set_var("DEVTOOLS_ENFORCE", "1");
            std::env::set_var("DEVTOOLS_LICENSE_KEY", "test-key-123");
            std::env::set_var("LICENSE_SERVER", format!("http://{}", addr));
        }

        let rt = tokio::runtime::Runtime::new().unwrap();
        let result = rt.block_on(check());

        unsafe {
            std::env::remove_var("DEVTOOLS_ENFORCE");
            std::env::remove_var("DEVTOOLS_LICENSE_KEY");
            std::env::remove_var("LICENSE_SERVER");
        }

        assert!(result.is_ok(), "check() failed: {:?}", result);
        let req = handle.join().unwrap();
        assert!(req.contains("POST /license/validate"));
        assert!(req.contains("\"key\":\"test-key-123\""));
        assert!(req.contains("\"product\":\"sessvault\""));
        assert!(!req.contains("test-key-123?") && !req.contains("key=test-key-123"));
    }
}
