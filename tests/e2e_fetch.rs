use sessvault::{browser, vault};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::thread;

fn start_server() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    thread::spawn(move || {
        for mut stream in listener.incoming().flatten().take(10) {
            let mut buf = [0u8; 4096];
            let n = stream.read(&mut buf).unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]);
            let body = format!(
                "<html><body><h1>Hello</h1><p>ok</p><pre>{}</pre></body></html>",
                if req.contains("Cookie:") {
                    "HAS_COOKIE"
                } else {
                    "NO_COOKIE"
                }
            );
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(resp.as_bytes());
        }
    });
    format!("http://127.0.0.1:{}/", addr.port())
}

#[tokio::test]
#[ignore]
async fn e2e_fetch_with_session() {
    let td = tempfile::tempdir().unwrap();
    unsafe {
        std::env::set_var("SESSVAULT_DATA_DIR", td.path());
    }
    unsafe {
        std::env::set_var("SESSVAULT_MASTER_KEY_HEX", "11".repeat(32));
    }

    let url = start_server();
    let allowed = vec!["127.0.0.1".to_string(), "localhost".to_string()];
    let state = vault::model::VaultStorageState {
        cookies: vec![vault::model::SerializableCookie {
            name: "session".into(),
            value: "abc123".into(),
            domain: "127.0.0.1".into(),
            path: "/".into(),
            expires: None,
            http_only: false,
            secure: false,
            same_site: Some("Lax".into()),
        }],
        origins: vec![],
    };
    vault::store::write_profile_atomic("test", &state).unwrap();

    let res = browser::cdp::fetch_with_session(&url, &allowed, &state, None, 500)
        .await
        .unwrap();
    assert!(res.html.contains("Hello"));
    assert!(res.final_url.starts_with("http://127.0.0.1"));
}
