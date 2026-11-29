use sessvault::{browser, vault};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::thread;

fn serve_once(listener: TcpListener, resp: String) {
    thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            let mut buf = [0u8; 4096];
            let _ = stream.read(&mut buf);
            let _ = stream.write_all(resp.as_bytes());
        }
    });
}

fn http_ok(body: &str) -> String {
    format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    )
}

#[tokio::test]
#[ignore]
async fn blocks_redirect_to_disallowed_domain() {
    let td = tempfile::tempdir().unwrap();
    unsafe {
        std::env::set_var("SESSVAULT_DATA_DIR", td.path());
        std::env::set_var("SESSVAULT_MASTER_KEY_HEX", "33".repeat(32));
    }
    // Disallowed target server
    let bad = TcpListener::bind("127.0.0.1:0").unwrap();
    let bad_port = bad.local_addr().unwrap().port();
    serve_once(bad, http_ok("<h1>BAD</h1>"));
    let _bad_url = format!("http://127.0.0.1:{}/bad", bad_port);

    // Allowed server redirects to disallowed (different host - use localhost vs 127.0.0.1 trick? both localhost-ish; better use 127.0.0.1 allowed only and redirect to 0.0.0.0? Hard locally.)
    // Simpler: allow 127.0.0.1 only, redirect to [::1] or a hostname that resolves differently. Or just redirect to http://example.com - but that needs internet.
    // Use localhost as disallowed: allow 127.0.0.1, redirect target is localhost.
    let good = TcpListener::bind("127.0.0.1:0").unwrap();
    let good_port = good.local_addr().unwrap().port();
    let body = format!(
        "HTTP/1.1 302 Found\r\nLocation: http://localhost:{}/bad\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        bad_port
    );
    serve_once(good, body);

    let url = format!("http://127.0.0.1:{}/", good_port);
    let allowed = vec!["127.0.0.1".to_string()];
    let state = vault::model::VaultStorageState::default();
    let res = browser::cdp::fetch_with_session(&url, &allowed, &state, None, 500).await;
    assert!(
        res.is_err(),
        "should block redirect to disallowed domain, got {:?}",
        res.map(|r| r.final_url)
    );
}

#[tokio::test]
#[ignore]
async fn blocks_subresource_to_disallowed_domain() {
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };
    let td = tempfile::tempdir().unwrap();
    unsafe {
        std::env::set_var("SESSVAULT_DATA_DIR", td.path());
        std::env::set_var("SESSVAULT_MASTER_KEY_HEX", "44".repeat(32));
    }

    let hit = Arc::new(AtomicBool::new(false));
    let hit2 = hit.clone();
    let bad = TcpListener::bind("127.0.0.1:0").unwrap();
    let bad_port = bad.local_addr().unwrap().port();
    thread::spawn(move || {
        if let Ok((mut stream, _)) = bad.accept() {
            hit2.store(true, Ordering::SeqCst);
            let mut buf = [0u8; 4096];
            let _ = stream.read(&mut buf);
            let _ = stream.write_all(http_ok("bad").as_bytes());
        }
    });

    let good = TcpListener::bind("127.0.0.1:0").unwrap();
    let good_port = good.local_addr().unwrap().port();
    let page = format!(
        "<html><body><h1>OK</h1><img src=\"http://localhost:{}/x.png\"></body></html>",
        bad_port
    );
    thread::spawn(move || {
        for mut stream in good.incoming().flatten().take(5) {
            let mut buf = [0u8; 4096];
            let _ = stream.read(&mut buf);
            let _ = stream.write_all(http_ok(&page).as_bytes());
        }
    });

    let url = format!("http://127.0.0.1:{}/", good_port);
    let allowed = vec!["127.0.0.1".to_string()]; // localhost disallowed
    let state = vault::model::VaultStorageState::default();
    let res = browser::cdp::fetch_with_session(&url, &allowed, &state, None, 1000)
        .await
        .unwrap();
    assert!(res.html.contains("OK"));
    // give a moment for any stray request
    std::thread::sleep(std::time::Duration::from_millis(500));
    assert!(
        !hit.load(Ordering::SeqCst),
        "disallowed subresource should not be fetched"
    );
}

#[tokio::test]
#[ignore]
async fn blocks_redirect_chain_to_disallowed_domain() {
    let td = tempfile::tempdir().unwrap();
    unsafe {
        std::env::set_var("SESSVAULT_DATA_DIR", td.path());
        std::env::set_var("SESSVAULT_MASTER_KEY_HEX", "66".repeat(32));
    }
    let bad = TcpListener::bind("127.0.0.1:0").unwrap();
    let bad_port = bad.local_addr().unwrap().port();
    serve_once(bad, http_ok("<h1>BAD</h1>"));

    let mid = TcpListener::bind("127.0.0.1:0").unwrap();
    let mid_port = mid.local_addr().unwrap().port();
    let mid_resp = format!(
        "HTTP/1.1 302 Found\r\nLocation: http://localhost:{}/bad\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        bad_port
    );
    serve_once(mid, mid_resp);

    let good = TcpListener::bind("127.0.0.1:0").unwrap();
    let good_port = good.local_addr().unwrap().port();
    let good_resp = format!(
        "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{}/mid\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        mid_port
    );
    serve_once(good, good_resp);

    let url = format!("http://127.0.0.1:{}/", good_port);
    let allowed = vec!["127.0.0.1".to_string()];
    let state = vault::model::VaultStorageState::default();
    let res = browser::cdp::fetch_with_session(&url, &allowed, &state, None, 500).await;
    assert!(
        res.is_err(),
        "redirect chain to disallowed should be blocked: {:?}",
        res.map(|r| r.final_url)
    );
}

#[tokio::test]
#[ignore]
async fn blocks_cross_origin_iframe_subresource() {
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };
    let td = tempfile::tempdir().unwrap();
    unsafe {
        std::env::set_var("SESSVAULT_DATA_DIR", td.path());
        std::env::set_var("SESSVAULT_MASTER_KEY_HEX", "77".repeat(32));
    }

    let hit = Arc::new(AtomicBool::new(false));
    let hit2 = hit.clone();
    let bad = TcpListener::bind("127.0.0.1:0").unwrap();
    let bad_port = bad.local_addr().unwrap().port();
    thread::spawn(move || {
        for mut stream in bad.incoming().flatten().take(5) {
            let mut buf = [0u8; 4096];
            let n = stream.read(&mut buf).unwrap_or(0);
            let line = String::from_utf8_lossy(&buf[..n])
                .lines()
                .next()
                .unwrap_or("")
                .to_string();
            eprintln!("[bad-server] got: {}", line);
            if line.starts_with("GET ") || line.starts_with("POST ") {
                hit2.store(true, Ordering::SeqCst);
            }
            let _ = stream.write_all(http_ok("<h1>BADFRAME</h1>").as_bytes());
        }
    });

    let good = TcpListener::bind("127.0.0.1:0").unwrap();
    let good_port = good.local_addr().unwrap().port();
    let page = format!(
        "<html><body><h1>OK</h1><iframe src=\"http://localhost:{}/frame\"></iframe></body></html>",
        bad_port
    );
    thread::spawn(move || {
        for mut stream in good.incoming().flatten().take(5) {
            let mut buf = [0u8; 4096];
            let _ = stream.read(&mut buf);
            let _ = stream.write_all(http_ok(&page).as_bytes());
        }
    });

    let url = format!("http://127.0.0.1:{}/", good_port);
    let allowed = vec!["127.0.0.1".to_string()];
    let state = vault::model::VaultStorageState::default();
    let res = browser::cdp::fetch_with_session(&url, &allowed, &state, None, 1000)
        .await
        .unwrap();
    assert!(res.html.contains("OK"));
    std::thread::sleep(std::time::Duration::from_millis(500));
    assert!(
        !hit.load(Ordering::SeqCst),
        "disallowed iframe should not be fetched"
    );
}

#[tokio::test]
#[ignore]
async fn handles_auth_challenge_without_hang() {
    let td = tempfile::tempdir().unwrap();
    unsafe {
        std::env::set_var("SESSVAULT_DATA_DIR", td.path());
        std::env::set_var("SESSVAULT_MASTER_KEY_HEX", "88".repeat(32));
    }
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    thread::spawn(move || {
        for mut stream in listener.incoming().flatten().take(5) {
            let mut buf = [0u8; 4096];
            let _ = stream.read(&mut buf);
            let resp = "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"x\"\r\nContent-Length: 12\r\nConnection: close\r\n\r\nUnauthorized";
            let _ = stream.write_all(resp.as_bytes());
        }
    });
    let url = format!("http://127.0.0.1:{}/", port);
    let allowed = vec!["127.0.0.1".to_string()];
    let state = vault::model::VaultStorageState::default();
    let res = tokio::time::timeout(
        std::time::Duration::from_secs(30),
        browser::cdp::fetch_with_session(&url, &allowed, &state, None, 500),
    )
    .await
    .expect("should not hang");
    // should return either page or error, but not hang
    assert!(res.is_ok() || res.is_err());
}

#[tokio::test]
#[ignore]
async fn allows_redirect_chain_within_allowlist() {
    let td = tempfile::tempdir().unwrap();
    unsafe {
        std::env::set_var("SESSVAULT_DATA_DIR", td.path());
        std::env::set_var("SESSVAULT_MASTER_KEY_HEX", "99".repeat(32));
    }
    let b = TcpListener::bind("127.0.0.1:0").unwrap();
    let b_port = b.local_addr().unwrap().port();
    serve_once(b, http_ok("<h1>FINAL</h1>"));
    let a = TcpListener::bind("127.0.0.1:0").unwrap();
    let a_port = a.local_addr().unwrap().port();
    let resp = format!(
        "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{}/final\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        b_port
    );
    serve_once(a, resp);
    let url = format!("http://127.0.0.1:{}/", a_port);
    let allowed = vec!["127.0.0.1".to_string()];
    let state = vault::model::VaultStorageState::default();
    let res = browser::cdp::fetch_with_session(&url, &allowed, &state, None, 500)
        .await
        .unwrap();
    assert!(res.html.contains("FINAL"));
}
