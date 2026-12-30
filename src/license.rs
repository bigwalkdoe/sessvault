//! Optional license enforcement for paid builds.
//!
//! Enforcement is opt-in: set `DEVTOOLS_ENFORCE=1` to require a valid key from
//! `DEVTOOLS_LICENSE_KEY` against `LICENSE_SERVER` before the CLI runs. Open
//! source and source builds are unaffected.

use anyhow::{Context, Result, bail};
#[cfg(feature = "arcvanti-license-sdk")]
use arcvanti_license_sdk::LicenseError;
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

    // Preferred path: verify a signed Ed25519 token via the SDK (offline
    // cache first, online refresh second). Falls back to the legacy POST when
    // no token is available or the service is unreachable.
    #[cfg(feature = "arcvanti-license-sdk")]
    match crate::license_sdk::check_license(&key, base.as_ref()).await {
        Ok(()) => return Ok(()),
        Err(LicenseError::NotConfigured) => { /* no token yet: use legacy path */ }
        Err(
            e @ (LicenseError::Expired(_)
            | LicenseError::InvalidSignature
            | LicenseError::AudienceMismatch { .. }),
        ) => {
            bail!("license validation failed: {e}");
        }
        Err(e) => {
            // Transient/service error: fall through to the legacy POST.
            // (sessvault has no direct tracing dependency.)
            let _ = e;
        }
    }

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
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let listener = Arc::new(listener);
        let requests: Arc<std::sync::Mutex<Vec<String>>> = Arc::new(Default::default());
        let stop = Arc::new(AtomicBool::new(false));

        let server_listener = Arc::clone(&listener);
        let server_requests = Arc::clone(&requests);
        let server_stop = Arc::clone(&stop);
        let handle = thread::spawn(move || {
            // Non-blocking accept loop so the thread can exit when the test
            // finishes (the SDK may make one refresh attempt plus the legacy
            // POST).
            server_listener
                .set_nonblocking(true)
                .expect("set_nonblocking");
            while !server_stop.load(Ordering::SeqCst) {
                match server_listener.accept() {
                    Ok((mut stream, _)) => {
                        let mut buf = [0u8; 4096];
                        let n = stream.read(&mut buf).unwrap_or(0);
                        let req = String::from_utf8_lossy(&buf[..n]).to_string();
                        server_requests.lock().unwrap().push(req);
                        let body = r#"{"valid":true}"#;
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        stream.write_all(resp.as_bytes()).ok();
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(std::time::Duration::from_millis(20));
                    }
                    Err(_) => break,
                }
            }
        });

        let cache_dir = tempfile::tempdir().unwrap();
        unsafe {
            std::env::set_var("DEVTOOLS_ENFORCE", "1");
            std::env::set_var("DEVTOOLS_LICENSE_KEY", "test-key-123");
            std::env::set_var("LICENSE_SERVER", format!("http://{}", addr));
            // Isolate the offline cache so the test doesn't depend on a
            // previously cached token from another test.
            std::env::set_var("ARC_LICENSE_CACHE_DIR", cache_dir.path());
        }

        let rt = tokio::runtime::Runtime::new().unwrap();
        let result = rt.block_on(check());

        unsafe {
            std::env::remove_var("DEVTOOLS_ENFORCE");
            std::env::remove_var("DEVTOOLS_LICENSE_KEY");
            std::env::remove_var("LICENSE_SERVER");
            std::env::remove_var("ARC_LICENSE_CACHE_DIR");
        }
        stop.store(true, Ordering::SeqCst);
        handle.join().unwrap();

        assert!(result.is_ok(), "check() failed: {:?}", result);

        let requests = requests.lock().unwrap();
        // The key must never appear in any request URL/query string.
        for req in requests.iter() {
            let request_line = req.lines().next().unwrap_or("");
            assert!(
                !request_line.contains("test-key-123"),
                "key leaked in URL: {}",
                request_line
            );
        }
        // The legacy POST fallback must carry the key in the JSON body.
        let legacy_post = requests
            .iter()
            .find(|req| {
                req.starts_with("POST /license/validate HTTP/1.1")
                    || req.starts_with("POST /license/validate HTTP/1.0")
            })
            .expect("expected a legacy POST /license/validate request");
        assert!(
            legacy_post.contains("\"key\":\"test-key-123\""),
            "key must be in the POST body: {}",
            legacy_post
        );
        assert!(legacy_post.contains("\"product\":\"sessvault\""));
    }
}
